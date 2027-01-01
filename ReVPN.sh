#!/usr/bin/env bash
# ============================================================================
# ReVPN — Hamachi-style CLI + nmtui-style TUI for the mesh VPN engine
#         (TUN + UDP hole punch + auto relay fallback + XDP zero-copy).
#
# The heavy lifting (TUN device, UDP hole punching, relay fallback, XDP)
# is all done by the compiled `ReVPN-engine` binary (built from meshvpn.cpp
# under engine/). This script is a friendly CLI in front of it, and — when
# run with no arguments at all — a full-screen interactive TUI, the same
# way `nmtui` is the no-argument counterpart to `nmcli`.
# ============================================================================
set -euo pipefail

SELF_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ENGINE_BIN="$SELF_DIR/build/ReVPN-engine"
STRESS_BIN="$SELF_DIR/tools/stress_client.py"

VERSION="2.0.0"

# ── Defaults (Hamachi-like: sane out of the box) ───────────────────────────
PORT=9000            # server bind port / client local udp port base
PORT_SET=false
WORKERS=4            # server worker threads
VPN_IP=""
CONNECT=""           # server address to join, ip:port
SUBNET=16
MTU=1340
SERVER_KEY=""        # client: the server's public key
XDP_IFACE=""
XDP_COPY=false
RELAY_ONLY=false
MODE=""

# Decentralized-mode defaults (no server — direct token exchange)
DC_ID=""
DC_PEER_TOKENS=()
DC_SESSION=""   # --session <file> — opt-in reconnect-on-restart, see run_decentralized()
                # in engine/meshvpn.cpp. Empty = off (default): tokens are
                # bearer secrets and are never written anywhere unless you
                # explicitly ask for this.

# Stress-test defaults
ST_CLIENTS=20
ST_DURATION=10
ST_RATE=500
ST_SIZE=512
ST_PORT=19099

fail() { echo "ReVPN: $*" >&2; exit 1; }

# Old configs and scripts may still ask for plaintext: refuse, don't ignore.
require_encrypt() {
    [[ "$1" == false ]] && fail "encryption can't be turned off any more (remove 'encrypt: false' / '--encrypt false')"
    return 0
}

# ============================================================================
# Preset — last-used settings, saved after every successful launch and
# reloaded as the new defaults next time (server/client/stress separately,
# so switching modes doesn't clobber each other's fields). `ReVPN.sh --reset`
# deletes it and falls back to the hardcoded defaults above.
# ============================================================================
# Saved inside this checkout's own config/ directory (next to
# server.yaml/client.yaml), not under the user's home — ReVPN.sh stays
# fully self-contained in wherever it's checked out. ReVPN needs root for
# --server/--client (TUN device, raw sockets), so a `sudo ./ReVPN.sh
# --client ...` run would otherwise leave this file root-owned, and a
# later plain `./ReVPN.sh` (as the normal user) couldn't rewrite it —
# ownership is handed back to the invoking user in save_preset() below.
CONFIG_DIR="$SELF_DIR/config"
CONFIG_FILE="$CONFIG_DIR/preset.conf"
# This machine's identity (private — never share or commit it) and, on a
# server, the list of devices that may join.
KEY_FILE="$CONFIG_DIR/identity.key"
AUTH_FILE="$CONFIG_DIR/authorized_keys"

load_preset() {
    # shellcheck disable=SC1090
    [[ -f "$CONFIG_FILE" ]] && source "$CONFIG_FILE"
    return 0
}

save_preset() {
    mkdir -p "$CONFIG_DIR"
    cat > "$CONFIG_FILE" <<EOF
# ReVPN saved preset — last settings used, reloaded automatically.
# Delete this file, or run: ReVPN.sh --reset
PORT=${PORT}
PORT_SET=${PORT_SET}
WORKERS=${WORKERS}
XDP_IFACE="${XDP_IFACE}"
XDP_COPY=${XDP_COPY}
VPN_IP="${VPN_IP}"
CONNECT="${CONNECT}"
SUBNET=${SUBNET}
MTU=${MTU}
SERVER_KEY="${SERVER_KEY}"
RELAY_ONLY=${RELAY_ONLY}
ST_CLIENTS=${ST_CLIENTS}
ST_DURATION=${ST_DURATION}
ST_RATE=${ST_RATE}
ST_SIZE=${ST_SIZE}
ST_PORT=${ST_PORT}
DC_ID="${DC_ID}"
DC_SESSION="${DC_SESSION}"
EOF
    # Hand ownership back to the real user when we're running under sudo,
    # so their own later non-sudo `./ReVPN.sh` can read AND rewrite it.
    if [[ "$(id -u)" -eq 0 && -n "${SUDO_UID:-}" && -n "${SUDO_GID:-}" ]]; then
        chown -R "${SUDO_UID}:${SUDO_GID}" "$CONFIG_DIR" 2>/dev/null || true
    fi
}

# ============================================================================
# Also write a real YAML file the engine itself can load with --config —
# same flat "key: value" format and keys as config/server.yaml /
# config/client.yaml, generated fresh from whatever mode was just
# launched. This is what lets a run you tried through the TUI or flags
# here turn straight into a `ReVPN-engine --config <file>` invocation for
# a systemd unit, Docker container, or anything else that shouldn't
# depend on this script. Peer tokens are never written here or
# to the preset.
# ============================================================================
save_yaml_config() {
    local mode="$1" out="$CONFIG_DIR/generated-${1}.yaml"
    mkdir -p "$CONFIG_DIR"
    local port_val=""
    [[ "$PORT_SET" == true ]] && port_val="$PORT"

    case "$mode" in
        server)
            cat > "$out" <<EOF
# Generated by ReVPN.sh — matches the server just launched.
# Load directly with: $ENGINE_BIN --mode server --config $out
port: ${PORT}
workers: ${WORKERS}
key_file: "${KEY_FILE}"
authorized: "${AUTH_FILE}"
xdp_iface: "${XDP_IFACE}"
xdp_copy: ${XDP_COPY}
vpn_ip: "${VPN_IP}"
subnet: ${SUBNET}
mtu: ${MTU}
EOF
            ;;
        client)
            cat > "$out" <<EOF
# Generated by ReVPN.sh — matches the client just launched.
# Load directly with: $ENGINE_BIN --mode client --config $out
connect: "${CONNECT}"
vpn_ip: "${VPN_IP}"
subnet: ${SUBNET}
port: ${port_val}
key_file: "${KEY_FILE}"
server_key: "${SERVER_KEY}"
mtu: ${MTU}
relay_only: ${RELAY_ONLY}
EOF
            ;;
        decentralized)
            cat > "$out" <<EOF
# Generated by ReVPN.sh — matches the decentralized node just launched.
# Peer tokens are not saved here — pass them
# with --peer-token (repeatable) alongside --config when you load this.
# Load directly with: $ENGINE_BIN --mode decentralized --config $out --peer-token <token>
id: "${DC_ID}"
vpn_ip: "${VPN_IP}"
subnet: ${SUBNET}
port: ${port_val}
key_file: "${KEY_FILE}"
mtu: ${MTU}
EOF
            ;;
        *) return 0 ;;
    esac

    if [[ "$(id -u)" -eq 0 && -n "${SUDO_UID:-}" && -n "${SUDO_GID:-}" ]]; then
        chown "${SUDO_UID}:${SUDO_GID}" "$out" 2>/dev/null || true
    fi
    echo "ReVPN: wrote $out"
}

# ============================================================================
# --config <file> — flat "key: value" YAML, one file for --server settings
# (config/server.yaml) and one for --client settings (config/client.yaml).
# Only simple scalars are supported (no nesting/lists) — that's all these
# settings need. Values here override the saved preset but are themselves
# overridden by any matching flag also given on the command line.
# ============================================================================
load_yaml_config() {
    local f="$1"
    [[ -f "$f" ]] || fail "config file not found: $f"

    local line key val
    while IFS= read -r line || [[ -n "$line" ]]; do
        line="${line%%#*}"                               # strip comments
        line="$(sed 's/^[[:space:]]*//;s/[[:space:]]*$//' <<<"$line")"
        [[ -z "$line" ]] && continue
        [[ "$line" != *:* ]] && continue

        key="${line%%:*}"
        val="${line#*:}"
        key="$(sed 's/[[:space:]]*$//' <<<"$key")"
        val="$(sed 's/^[[:space:]]*//;s/[[:space:]]*$//;s/^"//;s/"$//;s/^'"'"'//;s/'"'"'$//' <<<"$val")"

        case "$key" in
            port)          [[ -n "$val" ]] && { PORT="$val"; PORT_SET=true; } ;;
            workers)       WORKERS="$val" ;;
            xdp_iface)     XDP_IFACE="$val" ;;
            xdp_copy)      XDP_COPY="$val" ;;
            connect)       CONNECT="$val" ;;
            vpn_ip)        VPN_IP="$val" ;;
            subnet)        SUBNET="$val" ;;
            key_file)      [[ -n "$val" ]] && KEY_FILE="$val" ;;
            authorized)    [[ -n "$val" ]] && AUTH_FILE="$val" ;;
            server_key)    SERVER_KEY="$val" ;;
            mtu)           MTU="$val" ;;
            encrypt)       require_encrypt "$val" ;;
            relay_only)    RELAY_ONLY="$val" ;;
            clients)       ST_CLIENTS="$val" ;;
            duration)      ST_DURATION="$val" ;;
            rate)          ST_RATE="$val" ;;
            size)          ST_SIZE="$val" ;;
            stress_port)   ST_PORT="$val" ;;
            *) ;; # ignore unknown keys
        esac
    done < "$f"
}

# ============================================================================
# Help — modeled after `hamachi --help` style: short, verb-first, obvious.
# ============================================================================
usage() {
cat <<EOF
ReVPN ${VERSION} — simple mesh VPN (TUN device, UDP hole punching, auto relay)
Creative By Rezier Labs

USAGE:
  ReVPN.sh                                Launch the interactive TUI (like nmtui)
  ReVPN.sh --server  [options]           Start this machine as the relay/rendezvous server
  ReVPN.sh --client  [options]           Join a ReVPN server as a client (creates tun0)
  ReVPN.sh --decentralized [options]     Join a peer directly, no server — just a token
  ReVPN.sh --stress  [options]           Load-test the relay server (no root/TUN needed)
  ReVPN.sh --show-key                    Print this machine's public key
  ReVPN.sh --add-client <key> <vpn-ip> [name]    (on the server) let a device join
  ReVPN.sh --remove-client <name|vpn-ip|key>     (on the server) cut a device off
  ReVPN.sh --list-clients                (on the server) list allowed devices
  ReVPN.sh --help, -h                    Show this help
  ReVPN.sh --version                     Show version
  ReVPN.sh --reset                        Clear saved preset, then open the TUI
  ReVPN.sh --server --config <file>      Load server settings from a YAML file
  ReVPN.sh --client --config <file>      Load client settings from a YAML file

Last-used settings are saved automatically after every launch (to
config/preset.conf, next to this script) and reloaded as the defaults
next time you run ReVPN.sh, whether via the TUI or plain flags. Run
with --reset to wipe them and start fresh.

--config loads simple "key: value" settings from a YAML file — see
config/server.yaml and config/client.yaml for the full field list and
comments. Precedence, lowest to highest: hardcoded defaults → saved
preset → --config file → any flag also given on the command line.

  ./ReVPN.sh --server --config ./config/server.yaml
  ./ReVPN.sh --client --config ./config/client.yml

SECURITY — every device has its own key; nobody joins without being listed:
  1. on the server:  ReVPN.sh --show-key          → the SERVER key
  2. on the client:  ReVPN.sh --show-key          → the CLIENT key
  3. on the server:  ReVPN.sh --add-client <CLIENT key> 10.13.0.2 laptop
  4. on the client:  ReVPN.sh --client --server-key <SERVER key> ...
  Public keys may be shared freely. config/identity.key must never leave its
  machine. Adding and removing clients works while the server is running.
  Traffic is always encrypted; there is no option to turn that off.

SERVER OPTIONS:
  --port <n>          UDP port to listen on                 (default: ${PORT})
  --workers <n>        Number of worker threads              (default: ${WORKERS})
  --vpn-ip <ip>       Also join the mesh as a peer, reachable
                       at this VPN IP (default: pure bridge, no TUN)
  --subnet <n>         VPN network prefix length, with --vpn-ip (default: ${SUBNET})
  --xdp-iface <if>    Enable AF_XDP zero-copy on interface   (e.g. eth0)
                       Only works if built with: ./build.sh --xdp
  --xdp-copy          Force XDP copy-mode (compat, slower)

CLIENT OPTIONS:
  --connect <ip:port>  Address of the ReVPN server to join    (required)
  --server-key <key>   The server's public key                 (required)
  --vpn-ip <ip>        This node's VPN IP, as listed on the
                       server, e.g. 10.13.0.2                  (required)
  --subnet <n>         VPN network prefix length              (default: ${SUBNET})
  --port <n>           Local UDP port                          (default: 51820)
  --mtu <n>            TUN interface MTU, 576-9216              (default: ${MTU})
                       1500 for same-LAN peers, up to 9000 for jumbo
                       frames IF every hop on the real path supports them
  --relay-only         Never attempt direct UDP hole punching,
                       always relay through the server

  By default ReVPN ALWAYS tries direct UDP hole punching first between
  clients. If a direct path can't be established (symmetric NAT, firewall,
  etc.) it automatically falls back to relaying traffic through the server
  — no flag needed. Use --relay-only to skip punching entirely.

DECENTRALIZED OPTIONS:
  --id <name>          Your display name in the token                (required)
  --vpn-ip <ip>        This node's VPN IP, e.g. 10.13.0.2             (required)
  --subnet <n>         VPN network prefix length              (default: ${SUBNET})
  --port <n>           Local UDP port                          (default: 51001)
  --peer-token <tok>   A peer's token — repeat this flag once per peer
                       for a mesh of 3+. Skips the interactive paste prompt.
  --session <file>     Auto-reconnect on restart: saves this run's peer
                       tokens to <file> so a crash/restart doesn't need
                       them re-pasted. Delete the file to force a fresh
                       token exchange next run.

  No rendezvous/relay server anywhere — each side asks a public STUN
  server for its own address, packs it into a short token, and everyone
  in the mesh exchanges tokens directly (chat, voice, however). With
  no --peer-token, it prints your token, then waits for you to paste
  one peer's token per line (blank line to finish). Every peer needs
  every other peer's token — there's no server to introduce them, so
  mesh size is just how many tokens you hand-exchange. A token holds a
  public key, not a secret — but it decides who you trust, so exchange
  them where nobody else can alter them.

STRESS-TEST OPTIONS:
  --clients <n>        Simulated clients                       (default: ${ST_CLIENTS})
  --duration <s>        Test length in seconds                 (default: ${ST_DURATION})
  --rate <pps>          Packets/sec, per simulated client       (default: ${ST_RATE})
  --size <bytes>        Payload size per packet                 (default: ${ST_SIZE})
  --stress-port <n>     Port the throwaway test server binds to (default: ${ST_PORT})

EXAMPLES:
  # On the rendezvous machine (needs a public/reachable IP):
  sudo ReVPN.sh --server --port 9000

  # On each peer that wants to join the mesh:
  sudo ReVPN.sh --client --connect 203.0.113.10:9000 --server-key <key> --vpn-ip 10.13.0.2

  # Load-test the server engine itself:
  ReVPN.sh --stress --clients 200 --duration 30 --rate 1000

  # Two peers connecting directly, no server:
  sudo ReVPN.sh --decentralized --id alice --vpn-ip 10.13.0.2
  sudo ReVPN.sh --decentralized --id bob   --vpn-ip 10.13.0.3

  # A 3-peer mesh — everyone exchanges tokens with everyone:
  sudo ReVPN.sh --decentralized --id alice --vpn-ip 10.13.0.2 \
      --peer-token <bob's token> --peer-token <carol's token>

EOF
}

require_engine() {
    [[ -x "$ENGINE_BIN" ]] || fail "engine binary not built yet — run: $SELF_DIR/build.sh"
}

# ============================================================================
# Launchers — shared by both the flag-based CLI and the TUI below.
# ============================================================================
valid_key() { [[ "$1" =~ ^[A-Za-z0-9+/]{43}=$ ]]; }

# Prints this machine's public key, creating the private key the first time.
my_public_key() {
    require_engine
    mkdir -p "$CONFIG_DIR"
    local k; k="$("$ENGINE_BIN" --mode pubkey --key-file "$KEY_FILE")" || exit 1
    if [[ "$(id -u)" -eq 0 && -n "${SUDO_UID:-}" && -n "${SUDO_GID:-}" ]]; then
        chown "${SUDO_UID}:${SUDO_GID}" "$CONFIG_DIR" "$KEY_FILE" 2>/dev/null || true
    fi
    echo "$k"
}

add_client() {
    local key="${1:-}" ip="${2:-}" name="${3:-}" k i n o
    valid_key "$key" || fail "usage: --add-client <public key> <vpn-ip> [name]  (get the key with --show-key on that device)"
    [[ "$ip" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]] || fail "'$ip' is not an IPv4 address"
    for o in "${BASH_REMATCH[@]:1}"; do
        [[ "$o" == 0 || "$o" != 0* ]] && (( o <= 255 )) || fail "'$ip' is not an IPv4 address"
    done
    [[ "$name" =~ ^[A-Za-z0-9._-]*$ ]] || fail "a name may only contain letters, digits, '.', '_' and '-'"
    mkdir -p "$CONFIG_DIR"
    if [[ ! -f "$AUTH_FILE" ]]; then
        ( umask 077; echo "# Devices allowed to join: <public key> <vpn ip> [name]" > "$AUTH_FILE" )
    fi
    while read -r k i n _; do
        [[ "$k" == "$key" ]] && fail "that key is already listed as $i ${n:-}"
        [[ "$i" == "$ip" ]] && fail "$ip already belongs to ${n:-another device} — remove it first or pick another IP"
        [[ -n "$name" && "$n" == "$name" ]] && fail "there is already a device called $name"
    done < <(grep -v '^[[:space:]]*#' "$AUTH_FILE" || true)
    echo "$key $ip $name" >> "$AUTH_FILE"
    echo "ReVPN: $ip ${name:+($name) }may join now. A running server picks this up within seconds."
}

remove_client() {
    local who="${1:-}" tmp
    [[ -n "$who" ]] || fail "usage: --remove-client <name|vpn-ip|key>"
    [[ -f "$AUTH_FILE" ]] || fail "no devices are listed yet"
    tmp="$(mktemp "$AUTH_FILE.XXXXXX")"
    awk -v w="$who" '!/^[[:space:]]*#/ && ($1==w || $2==w || $3==w) {next} {print}' "$AUTH_FILE" > "$tmp"
    if cmp -s "$tmp" "$AUTH_FILE"; then rm -f "$tmp"; fail "no device matches '$who'"; fi
    chown --reference="$AUTH_FILE" "$tmp" 2>/dev/null || true
    mv "$tmp" "$AUTH_FILE"
    echo "ReVPN: removed $who. A running server cuts it off within seconds."
}

launch_server() {
    require_engine
    local key; key="$(my_public_key)" || exit 1
    local args=(--mode server --bind "0.0.0.0:${PORT}" --workers "${WORKERS}"
                --key-file "$KEY_FILE" --authorized "$AUTH_FILE")
    [[ -n "$XDP_IFACE" ]] && args+=(--xdp-iface "$XDP_IFACE")
    [[ "$XDP_COPY" == true ]] && args+=(--xdp-copy)
    [[ -n "$VPN_IP" ]] && args+=(--vpn-ip "$VPN_IP" --subnet "$SUBNET" --mtu "$MTU")

    if [[ -n "$VPN_IP" ]]; then
        echo "ReVPN: starting server on 0.0.0.0:${PORT} (${WORKERS} workers), joining mesh as ${VPN_IP}/${SUBNET}"
    else
        echo "ReVPN: starting server on 0.0.0.0:${PORT} (${WORKERS} workers)"
    fi
    echo "ReVPN: clients need this server key: $key"
    save_preset
    save_yaml_config server
    exec "$ENGINE_BIN" "${args[@]}"
}

launch_client() {
    require_engine
    [[ -n "$VPN_IP" ]]  || fail "--client requires --vpn-ip <ip>"
    [[ -n "$CONNECT" ]] || fail "--client requires --connect <ip:port>"
    local key; key="$(my_public_key)" || exit 1
    valid_key "$SERVER_KEY" || fail "--client requires --server-key <key>
  1. on the server, run:  ReVPN.sh --show-key                       and use that key here
  2. on the server, run:  ReVPN.sh --add-client $key $VPN_IP"

    local comm="p2p"
    [[ "$RELAY_ONLY" == true ]] && comm="relay"

    local args=(--mode client --vpn-ip "$VPN_IP" --server "$CONNECT" --comm "$comm"
                --subnet "$SUBNET" --mtu "$MTU"
                --key-file "$KEY_FILE" --server-key "$SERVER_KEY")
    [[ "$PORT_SET" == true ]] && args+=(--port "$PORT")

    echo "ReVPN: joining ${CONNECT} as ${VPN_IP}/${SUBNET}  (mode=${comm})"
    echo "ReVPN: this device's key: $key"
    [[ "$comm" == "p2p" ]] && echo "ReVPN: will try direct UDP hole punching, auto-relay on failure"
    save_preset
    save_yaml_config client
    exec "$ENGINE_BIN" "${args[@]}"
}

launch_stress() {
    require_engine
    command -v python3 >/dev/null 2>&1 || fail "--stress needs python3"
    save_preset
    exec "$SELF_DIR/stress_test.sh" \
        --port "$ST_PORT" --clients "$ST_CLIENTS" \
        --duration "$ST_DURATION" --rate "$ST_RATE" --size "$ST_SIZE"
}

launch_decentralized() {
    require_engine
    [[ -n "$VPN_IP" ]] || fail "--decentralized requires --vpn-ip <ip>"
    [[ -n "$DC_ID" ]]  || fail "--decentralized requires --id <name>"
    local key; key="$(my_public_key)" || exit 1

    local args=(--mode decentralized --id "$DC_ID" --vpn-ip "$VPN_IP"
                --subnet "$SUBNET" --mtu "$MTU" --key-file "$KEY_FILE")
    [[ "$PORT_SET" == true ]] && args+=(--port "$PORT")
    for tok in "${DC_PEER_TOKENS[@]}"; do
        [[ -n "$tok" ]] && args+=(--peer-token "$tok")
    done
    if [[ -n "$DC_SESSION" ]]; then
        args+=(--session "$DC_SESSION")
        echo "ReVPN: reconnect-on-restart enabled — session file: $DC_SESSION"
    fi

    echo "ReVPN: decentralized mode — no server, direct token exchange with your peer(s)"
    save_preset
    save_yaml_config decentralized
    exec "$ENGINE_BIN" "${args[@]}"
}

# ============================================================================
# TUI — nmtui-style full-screen menu, shown automatically when ReVPN.sh is run
# with NO arguments at all. Uses whiptail (or dialog as a fallback); both
# are the same libnewt-family tool nmtui itself is built on.
# ============================================================================
TUI_TOOL=""
pick_tui_tool() {
    if command -v whiptail >/dev/null 2>&1; then TUI_TOOL="whiptail"
    elif command -v dialog >/dev/null 2>&1;   then TUI_TOOL="dialog"
    else TUI_TOOL=""
    fi
}

# box <height> <width> -- <mode-specific-args...>
box() { "$TUI_TOOL" --backtitle "ReVPN ${VERSION} — Mesh VPN — Creative By Rezier Labs" "$@" 3>&1 1>&2 2>&3; }

tui_input() { # title text default height width
    box --title "$1" --inputbox "$2" "$4" "$5" "$3"
}

tui_yesno() { # title text [height] [width] -> 0=yes 1=no
    "$TUI_TOOL" --backtitle "ReVPN ${VERSION} — Mesh VPN — Creative By Rezier Labs" \
        --title "$1" --yesno "$2" "${3:-10}" "${4:-60}"
}

tui_msg() {
    "$TUI_TOOL" --backtitle "ReVPN ${VERSION} — Mesh VPN — Creative By Rezier Labs" \
        --title "$1" --msgbox "$2" 16 70
}

xdp_supported() { [[ -f "$SELF_DIR/build/.xdp_enabled" ]]; }

# Real network interfaces on this machine (excludes loopback), for the
# AF_XDP picker below — never free-typed, always chosen from what exists.
list_interfaces() {
    ip -o link show 2>/dev/null \
        | awk -F': ' '{print $2}' \
        | sed 's/@.*//' \
        | grep -v '^lo$' \
        || true
}

tui_pick_xdp_iface() {
    local ifaces=()
    while IFS= read -r ifn; do
        [[ -n "$ifn" ]] && ifaces+=("$ifn" "Enable AF_XDP zero-copy on $ifn")
    done < <(list_interfaces)

    if [[ ${#ifaces[@]} -eq 0 ]]; then
        tui_msg "AF_XDP" "No network interfaces were found to pick from.\n\nContinuing without AF_XDP (recvmmsg)."
        XDP_IFACE=""
        return 0
    fi

    local choice
    choice="$(box --title "Server: AF_XDP Interface" --menu \
        "Pick a NIC for zero-copy AF_XDP, or None to use recvmmsg:" \
        $(( ${#ifaces[@]} / 2 + 9 )) 64 $(( ${#ifaces[@]} / 2 + 1 )) \
        None "Disable AF_XDP (use recvmmsg)" \
        "${ifaces[@]}")" || return 1

    [[ "$choice" == "None" ]] && XDP_IFACE="" || XDP_IFACE="$choice"
    return 0
}

tui_pick_port() { # label default_port
    local label="$1" def="$2" choice
    choice="$(box --title "${label}: Local UDP Port" --menu \
        "How should the local UDP port (STUN + hole punching) be chosen?" \
        13 64 2 \
        automatic "Let the engine pick its default (${def})" \
        manual    "Enter a specific port yourself")" || return 1

    if [[ "$choice" == "manual" ]]; then
        local cur="$def"
        [[ "$PORT_SET" == true ]] && cur="$PORT"
        PORT="$(tui_input "${label}: Local UDP Port" \
            "Local UDP port to bind/punch from\n(pick your own for a stable firewall/port-forward rule across restarts)" \
            "$cur" 11 64)" || return 1
        PORT_SET=true
    else
        PORT_SET=false
    fi
    return 0
}

tui_server_form() {
    PORT="$(tui_input "Server: UDP Port"     "Port to listen on"        "$PORT"    10 60)"    || return 1
    WORKERS="$(tui_input "Server: Workers"    "Worker threads"           "$WORKERS" 10 60)"    || return 1

    if xdp_supported; then
        tui_pick_xdp_iface || return 1
    else
        XDP_IFACE=""
    fi
    PORT_SET=true

    if tui_yesno "Server as peer" \
"Also join the mesh yourself, so clients can reach
this server machine at its own VPN IP (not just
relay/rendezvous for each other)?

(Linux only — needs root, same as a client's TUN.)"; then
        VPN_IP="$(tui_input "Server: VPN IP" "This server's VPN IP, e.g. 10.13.0.1" "${VPN_IP:-10.13.0.1}" 10 60)" || return 1
        SUBNET="$(tui_input "Server: Subnet Prefix" "VPN network prefix length" "$SUBNET" 10 60)" || return 1
    else
        VPN_IP=""
    fi

    tui_yesno "Confirm" \
"Start Server (relay / rendezvous):

  Port     : ${PORT}
  Workers  : ${WORKERS}
  XDP Iface: ${XDP_IFACE:-None}
  VPN IP   : $([[ -n "$VPN_IP" ]] && echo "${VPN_IP}/${SUBNET}  (server joins as a peer)" || echo "None (pure bridge)")

Proceed?" 13 60 || return 1
    return 0
}

tui_client_form() {
    CONNECT="$(tui_input "Client: Server Address" "Address of the server to join, ip:port" "$CONNECT" 10 60)" || return 1
    VPN_IP="$(tui_input  "Client: VPN IP"          "This node's VPN IP, e.g. 10.13.0.2" "${VPN_IP:-10.13.0.2}" 10 60)" || return 1
    SUBNET="$(tui_input  "Client: Subnet Prefix"   "VPN network prefix length" "$SUBNET" 10 60)" || return 1

    while true; do
        SERVER_KEY="$(tui_input "Client: Server Key" \
            "The server's public key (run ReVPN.sh --show-key on the server)" "$SERVER_KEY" 10 72)" || return 1
        valid_key "$SERVER_KEY" && break
        tui_msg "Server Key" "That is not a valid key. It is 44 characters long and ends with '='."
    done

    if tui_yesno "Hole Punching" \
"Try direct UDP hole punching between peers first,
And automatically fall back to relaying through
The server if punching fails?

(Choose 'No' to force relay-only.)"; then
        RELAY_ONLY=false
    else
        RELAY_ONLY=true
    fi

    tui_pick_port "Client" 51820 || return 1

    tui_yesno "Confirm" \
"Join as Client:

  Server     : ${CONNECT}
  VPN IP     : ${VPN_IP}/${SUBNET}
  Mode       : $([[ "$RELAY_ONLY" == true ]] && echo "Relay-only" || echo "P2P + auto relay fallback")
  Local port : $([[ "$PORT_SET" == true ]] && echo "$PORT (manual)" || echo "automatic (engine default, 51820)")

Proceed?" 14 64 || return 1
    return 0
}

tui_decentralized_form() {
    DC_ID="$(tui_input "Decentralized: Your Name" "Your display name, shown in the token" "${DC_ID:-me}" 10 60)" || return 1
    VPN_IP="$(tui_input "Decentralized: VPN IP" "This node's VPN IP, e.g. 10.13.0.2" "${VPN_IP:-10.13.0.2}" 10 60)" || return 1
    SUBNET="$(tui_input "Decentralized: Subnet Prefix" "VPN network prefix length" "$SUBNET" 10 60)" || return 1

    tui_pick_port "Decentralized" 51001 || return 1

    if tui_yesno "Reconnect on restart" \
"Save this run's peer tokens to a file, so a crash
or restart of this node reconnects automatically
instead of needing them re-pasted?

The file is only accessible to its owner. Delete it
any time to force a fresh token exchange.

Enable session file?"; then
        DC_SESSION="$(tui_input "Decentralized: Session File" \
            "Path to save/load peer tokens for reconnect-on-restart" \
            "${DC_SESSION:-$CONFIG_DIR/session-${DC_ID}.token}" 11 70)" || return 1
    else
        DC_SESSION=""
    fi

    tui_yesno "Confirm" \
"Connect directly to a peer — no server:

  Your name  : ${DC_ID}
  VPN IP     : ${VPN_IP}/${SUBNET}
  Local port : $([[ "$PORT_SET" == true ]] && echo "$PORT (manual)" || echo "automatic (engine default, 51001)")
  Session    : $([[ -n "$DC_SESSION" ]] && echo "$DC_SESSION" || echo "off (always re-paste tokens)")

Next: this will drop to a plain screen. It prints a short
token — send that to every peer you want in the mesh (chat,
voice, ...) — then asks you to paste each peer's token back,
one per line (blank line to finish). Everyone connects directly
to everyone; a 2-peer link or a larger mesh both work the same way.

Proceed?" 24 70 || return 1
    return 0
}

tui_persistence_form() {
    local mode_choice
    mode_choice="$(box --title "Startup Persistence" --menu \
        "Run which mode automatically on every boot?" 12 64 2 \
        client "Join a server as a client, on startup" \
        server "Start the relay/rendezvous server, on startup" \
    )" || return 1
    PERSIST_MODE="$mode_choice"

    local default_cfg="$CONFIG_DIR/generated-${PERSIST_MODE}.yaml"
    [[ -f "$default_cfg" ]] || default_cfg="$CONFIG_DIR/${PERSIST_MODE}.yaml"
    PERSIST_CFG="$(tui_input "Startup Persistence: Config File" \
        "Path to the YAML config to load on every boot\n(a --config file saved earlier, e.g. from this menu)" \
        "$default_cfg" 11 70)" || return 1

    if [[ ! -f "$PERSIST_CFG" ]]; then
        tui_msg "Not Found" "No file at:\n\n  $PERSIST_CFG\n\nRun ${PERSIST_MODE^} once first (it saves config/generated-${PERSIST_MODE}.yaml), then come back here."
        return 1
    fi

    tui_yesno "Confirm" \
"Install as a systemd service, starting on every boot:

  Mode   : ${PERSIST_MODE}
  Config : ${PERSIST_CFG}

This writes a unit file to:
  ${CONFIG_DIR}/systemd/revpn-${PERSIST_MODE}.service

And prints the sudo commands to install + enable it
(nothing is installed system-wide without your say-so).

Proceed?" 15 70 || return 1
    return 0
}

write_persistence_unit() {
    local mode="$1" cfg="$2"
    local unit_dir="$CONFIG_DIR/systemd"
    local unit_file="$unit_dir/revpn-${mode}.service"
    mkdir -p "$unit_dir"

    cat > "$unit_file" <<EOF
[Unit]
Description=ReVPN mesh VPN (${mode} mode)
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=${ENGINE_BIN} --mode ${mode} --config ${cfg}
WorkingDirectory=${SELF_DIR}
StandardOutput=journal
StandardError=journal
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
EOF

    if [[ "$(id -u)" -eq 0 && -n "${SUDO_UID:-}" && -n "${SUDO_GID:-}" ]]; then
        chown "${SUDO_UID}:${SUDO_GID}" "$unit_file" 2>/dev/null || true
    fi

    local install_cmds
    install_cmds="sudo cp \"$unit_file\" /etc/systemd/system/revpn-${mode}.service
sudo systemctl daemon-reload
sudo systemctl enable --now revpn-${mode}"

    if [[ -n "$TUI_TOOL" ]]; then
        tui_msg "Unit File Written" "Wrote:
  $unit_file

To install and start it on boot, run:

  ${install_cmds}"
    fi
    echo "ReVPN: wrote $unit_file"
    echo "ReVPN: to install and enable it, run:"
    echo "  $install_cmds"
}

tui_stress_form() {
    ST_CLIENTS="$(tui_input  "Stress Test: Clients"  "Simulated clients"     "$ST_CLIENTS"  10 60)" || return 1
    ST_DURATION="$(tui_input "Stress Test: Duration" "Test length, seconds"  "$ST_DURATION" 10 60)" || return 1
    ST_RATE="$(tui_input     "Stress Test: Rate"     "Packets/sec per client" "$ST_RATE"    10 60)" || return 1
    ST_SIZE="$(tui_input     "Stress Test: Size"     "Payload bytes/packet"   "$ST_SIZE"    10 60)" || return 1

    tui_yesno "Confirm" \
"Run Relay-Server Stress Test:

  Clients : ${ST_CLIENTS}
  Duration: ${ST_DURATION}s
  Rate    : ${ST_RATE} pps/client
  Size    : ${ST_SIZE} bytes

No root or TUN device needed. Proceed?" || return 1
    return 0
}

tui_main() {
    pick_tui_tool
    if [[ -z "$TUI_TOOL" ]]; then
        echo "ReVPN: No arguments given, and no TUI tool found." >&2
        echo "       Install one to get the interactive menu:" >&2
        echo "         sudo apt install whiptail   # or: sudo apt install dialog" >&2
        echo >&2
        usage
        exit 1
    fi

    while true; do
        CHOICE="$(box --title "ReVPN — Main Menu" --menu \
            "No arguments given — pick what to do (like nmtui):" 21 70 8 \
            Server        "Start this machine as the relay/rendezvous server" \
            Client        "Join a ReVPN server as a client"                  \
            Decentralized "Connect directly to a peer — no server, just a token" \
            Keys          "This machine's key, and who may join this server" \
            Stress        "Stress-test the relay server (no root needed)"    \
            Persistence   "Set as startup persistence (run on every boot)"    \
            Help          "Show full --help text"                            \
            Quit          "Exit"                                             \
        )" || exit 0

        case "$CHOICE" in
            Server)
                if [[ ! -x "$ENGINE_BIN" ]]; then
                    tui_msg "Not Built" "Engine binary missing.\n\nRun ./build.sh first, then re-run ReVPN.sh."
                    continue
                fi
                tui_server_form && { clear; MODE=server; launch_server; }
                ;;
            Client)
                if [[ ! -x "$ENGINE_BIN" ]]; then
                    tui_msg "Not Built" "Engine binary missing.\n\nRun ./build.sh first, then re-run ReVPN.sh."
                    continue
                fi
                tui_client_form && { clear; MODE=client; launch_client; }
                ;;
            Decentralized)
                if [[ ! -x "$ENGINE_BIN" ]]; then
                    tui_msg "Not Built" "Engine binary missing.\n\nRun ./build.sh first, then re-run ReVPN.sh."
                    continue
                fi
                tui_decentralized_form && { clear; MODE=decentralized; launch_decentralized; }
                ;;
            Keys)
                if [[ ! -x "$ENGINE_BIN" ]]; then
                    tui_msg "Not Built" "Engine binary missing.\n\nRun ./build.sh first, then re-run ReVPN.sh."
                    continue
                fi
                tui_msg "Keys" "This machine's public key:\n\n  $(my_public_key 2>/dev/null)\n\nAllowed to join this server:\n$(grep -v '^#' "$AUTH_FILE" 2>/dev/null | awk '{print "  " $2 "  " $3}' || true)\n\nAdd one:  ReVPN.sh --add-client <key> <vpn-ip> [name]"
                ;;
            Stress)
                tui_stress_form && { clear; launch_stress; }
                ;;
            Persistence)
                tui_persistence_form && { clear; write_persistence_unit "$PERSIST_MODE" "$PERSIST_CFG"; }
                ;;
            Help)
                tui_msg "ReVPN.sh --help" "$(usage)"
                ;;
            Quit|"") exit 0 ;;
        esac
    done
}

# ============================================================================
# Entry point
# ============================================================================

# --reset and --config are pulled out of the argument list first, wherever
# they appear, so the remaining flags (parsed below) still get the final
# say over anything a --config file sets.
RESET=false
CONFIG_ARG=""
_ARGS=()
while [[ $# -gt 0 ]]; do
    case "$1" in
        --reset)  RESET=true; shift ;;
        --config) CONFIG_ARG="$2"; shift 2 ;;
        *) _ARGS+=("$1"); shift ;;
    esac
done
set -- "${_ARGS[@]}"

if [[ "$RESET" == true ]]; then
    rm -f "$CONFIG_FILE"
    echo "ReVPN: saved preset cleared — using defaults"
else
    load_preset
fi

if [[ -n "$CONFIG_ARG" ]]; then
    load_yaml_config "$CONFIG_ARG"
    echo "ReVPN: loaded config $CONFIG_ARG"
fi

if [[ $# -eq 0 ]]; then
    tui_main
    exit 0
fi

while [[ $# -gt 0 ]]; do
    case "$1" in
        --server) MODE="server"; shift ;;
        --client) MODE="client"; shift ;;
        --decentralized) MODE="decentralized"; shift ;;
        --stress) MODE="stress"; shift ;;
        --show-key)      my_public_key; exit 0 ;;
        --add-client)    add_client "${2:-}" "${3:-}" "${4:-}"; exit 0 ;;
        --remove-client) remove_client "${2:-}"; exit 0 ;;
        --list-clients)  grep -v '^[[:space:]]*#' "$AUTH_FILE" 2>/dev/null | awk '{printf "%-16s %-20s %s\n",$2,$3,$1}' || true; exit 0 ;;
        --help|-h) usage; exit 0 ;;
        --version) echo "ReVPN ${VERSION}"; exit 0 ;;

        --port)        PORT="$2"; PORT_SET=true; shift 2 ;;
        --workers)     WORKERS="$2"; shift 2 ;;
        --xdp-iface)   XDP_IFACE="$2"; shift 2 ;;
        --xdp-copy)    XDP_COPY=true; shift ;;

        --connect)     CONNECT="$2"; shift 2 ;;
        --vpn-ip)      VPN_IP="$2"; shift 2 ;;
        --subnet)      SUBNET="$2"; shift 2 ;;
        --server-key)  SERVER_KEY="$2"; shift 2 ;;
        --node-id)     echo "ReVPN: --node-id is ignored: devices are identified by their key now" >&2; shift 2 ;;
        --mtu)         MTU="$2"; shift 2 ;;
        --encrypt)     require_encrypt "$2"; shift 2 ;;
        --relay-only)  RELAY_ONLY=true; shift ;;

        --id)          DC_ID="$2"; shift 2 ;;
        --peer-token)  DC_PEER_TOKENS+=("$2"); shift 2 ;;
        --session)     DC_SESSION="$2"; shift 2 ;;

        --clients)     ST_CLIENTS="$2"; shift 2 ;;
        --duration)    ST_DURATION="$2"; shift 2 ;;
        --rate)        ST_RATE="$2"; shift 2 ;;
        --size)        ST_SIZE="$2"; shift 2 ;;
        --stress-port) ST_PORT="$2"; shift 2 ;;

        *) fail "unknown option '$1' (see: ReVPN.sh --help)" ;;
    esac
done

[[ -z "$MODE" ]] && { usage; fail "one of --server, --client, --decentralized or --stress is required"; }

case "$MODE" in
    server)        launch_server ;;
    client)        launch_client ;;
    decentralized) launch_decentralized ;;
    stress)        launch_stress ;;
esac
