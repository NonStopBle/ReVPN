// ============================================================================
// meshvpn.cpp — Hub-and-spoke VPN, optimized for high throughput
// ============================================================================
// Created by Rezier Labs
// License: PolyForm Noncommercial 1.0.0 — see LICENSE in the repository root.
// ============================================================================
// Version printed in the startup banner and --help — bump this on every
// change so a test log can be matched back to the exact build it ran.
#define REVPN_VERSION "2.0.0"
// ============================================================================
// Build: ./build.sh   (needs libsodium-dev; see engine/CMakeLists.txt)
//   g++ -std=c++17 -O3 -pthread meshvpn.cpp -lsodium -o ReVPN-engine
//
// SERVER (bridge/router — no TUN unless --vpn-ip is given):
//   ReVPN-engine --mode server --bind 0.0.0.0:9000 --authorized authorized_keys
//
// CLIENT:
//   ReVPN-engine --mode client --vpn-ip 10.13.0.2 --server 1.2.3.4:9000
//                --server-key <server public key> --comm p2p
//
// Security model (details in secure.hpp and the README's Security section):
//   - Every node has a Curve25519 key. The server admits only keys listed in
//     authorized_keys, each tied to one VPN IP.
//   - Nothing received from the network has any effect before it has been
//     authenticated, and there is no unencrypted mode.
//   - Client ↔ client traffic is encrypted end to end; the server relays it
//     without being able to read it. Clients do rely on the server to tell
//     them each other's public keys.
//
// Punch state machine:
//   PUNCHING ──10s──► FALLBACK (relay)
//       ↓ ack             ↓ 30s bg retry
//   DIRECT ──3s drop──► FALLBACK
//   In FALLBACK with gave_up=true: no auto-retry.  'f' to force.
// ============================================================================

#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <map>
#include <memory>
#include <sys/stat.h>
#include <mutex>
#include <queue>
#include <shared_mutex>
#include <sstream>
#include <stdexcept>
#include <iostream>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

#include "secure.hpp"

// ============================================================================
// Cross-platform socket/OS layer.
//
// SERVER mode (rendezvous/relay, no TUN) is fully cross-platform: it only
// needs UDP sockets + threads, so a MinGW/Windows build of this same source
// gets a real, working ReVPN-engine.exe server that interoperates with the
// Linux engine, byte-for-byte same wire protocol.
//
// CLIENT mode needs a TUN device. Linux uses /dev/net/tun; Windows has no
// equivalent kernel primitive, so this build loads Wintun (wintun.dll,
// https://www.wintun.net/) dynamically and drives it directly — same
// adapter tech OpenVPN2/WireGuard use on Windows. Untested on real Windows
// hardware (built/run so far only under Wine — see README's Windows-builds
// section); ReVPN-py's client has an independent Wintun backend too.
// ============================================================================
#ifdef _WIN32
  #define WIN32_LEAN_AND_MEAN
  #include <winsock2.h>
  #include <ws2tcpip.h>
  #include <windows.h>
  #include <objbase.h> // CoCreateGuid — Wintun adapter identity
  #pragma comment(lib, "ws2_32.lib")
  #pragma comment(lib, "ole32.lib")
  #define CLOSESOCK(fd) closesocket((SOCKET)(fd))
  #define SOCK_ERRNO WSAGetLastError()
  // WSAPOLLFD has the same fd/events/revents layout POSIX pollfd does, so
  // the existing poll(&pfd, 1, ms) call sites work unchanged on a SOCKET.
  typedef WSAPOLLFD pollfd;
  static inline int poll(pollfd* fds, unsigned long n, int timeout) {
      return WSAPoll(fds, n, timeout);
  }

  // ── Wintun (https://www.wintun.net/) — loaded dynamically via
  // LoadLibraryW/GetProcAddress rather than linked against an import lib,
  // so ReVPN-engine.exe still runs (server mode, or --help) on a machine
  // that doesn't have wintun.dll — only --mode client needs it present.
  // Signatures per the API reference at git.zx2c4.com/wintun/about/#reference
  // (all strings are WCHAR*, all sizes are DWORD).
  struct WintunApi {
      HMODULE dll = nullptr;
      void*    (WINAPI *CreateAdapter)(const wchar_t*, const wchar_t*, const GUID*) = nullptr;
      void     (WINAPI *CloseAdapter)(void*) = nullptr;
      void*    (WINAPI *StartSession)(void*, DWORD) = nullptr;
      void     (WINAPI *EndSession)(void*) = nullptr;
      HANDLE   (WINAPI *GetReadWaitEvent)(void*) = nullptr;
      uint8_t* (WINAPI *ReceivePacket)(void*, DWORD*) = nullptr;
      void     (WINAPI *ReleaseReceivePacket)(void*, const uint8_t*) = nullptr;
      uint8_t* (WINAPI *AllocateSendPacket)(void*, DWORD) = nullptr;
      void     (WINAPI *SendPacket)(void*, const uint8_t*) = nullptr;

      bool load() {
          if (dll) return true; // already loaded
          dll = LoadLibraryW(L"wintun.dll");
          if (!dll) return false;
          CreateAdapter        = (decltype(CreateAdapter))       GetProcAddress(dll, "WintunCreateAdapter");
          CloseAdapter         = (decltype(CloseAdapter))        GetProcAddress(dll, "WintunCloseAdapter");
          StartSession         = (decltype(StartSession))        GetProcAddress(dll, "WintunStartSession");
          EndSession           = (decltype(EndSession))          GetProcAddress(dll, "WintunEndSession");
          GetReadWaitEvent     = (decltype(GetReadWaitEvent))    GetProcAddress(dll, "WintunGetReadWaitEvent");
          ReceivePacket        = (decltype(ReceivePacket))       GetProcAddress(dll, "WintunReceivePacket");
          ReleaseReceivePacket = (decltype(ReleaseReceivePacket))GetProcAddress(dll, "WintunReleaseReceivePacket");
          AllocateSendPacket   = (decltype(AllocateSendPacket))  GetProcAddress(dll, "WintunAllocateSendPacket");
          SendPacket           = (decltype(SendPacket))          GetProcAddress(dll, "WintunSendPacket");
          return CreateAdapter && CloseAdapter && StartSession && EndSession &&
                 GetReadWaitEvent && ReceivePacket && ReleaseReceivePacket &&
                 AllocateSendPacket && SendPacket;
      }
  };
  static WintunApi g_wintun;
#else
  #include <arpa/inet.h>
  #include <fcntl.h>
  #include <ifaddrs.h>
  #include <linux/if_tun.h>
  #include <net/if.h>
  #include <netinet/in.h>
  #include <poll.h>
  #include <pthread.h>
  #include <sched.h>
  #include <sys/epoll.h>
  #include <sys/ioctl.h>
  #include <sys/socket.h>
  #include <sys/timerfd.h>
  #include <unistd.h>
  #define CLOSESOCK(fd) close(fd)
  #define SOCK_ERRNO errno
#endif

// ── Optional AF_XDP zero-copy (requires kernel >= 5.1, Linux-only) ────────
// Build: g++ ... -DWITH_XDP meshvpn.cpp xdp_sock.cpp -lbpf -o meshvpn
#ifdef WITH_XDP
#include "xdp_sock.hpp"
#endif

// ── Footprint tuning ─────────────────────────────────────────────────────────
// REVPN_LOWMEM picks small defaults for constrained targets (e.g. a 4G LTE
// modem with ~400 MB RAM). Each knob can also be overridden individually from
// the compiler command line. The default (no REVPN_LOWMEM) keeps the original
// high-throughput values, so x86 server builds are unchanged.
#ifdef REVPN_LOWMEM
  #ifndef REVPN_BATCH
    #define REVPN_BATCH 8            // was 64 — recvmmsg/sendmmsg batch
  #endif
  #ifndef REVPN_SOCKBUF
    #define REVPN_SOCKBUF (1 << 20)  // 1 MB — was 64 MB per socket, each way
  #endif
#else
  #ifndef REVPN_BATCH
    #define REVPN_BATCH 64
  #endif
  #ifndef REVPN_SOCKBUF
    #define REVPN_SOCKBUF (64 * 1024 * 1024)
  #endif
#endif

// recvmmsg / sendmmsg batch size (Linux fast path only — see recv_batch())
static constexpr int BATCH = REVPN_BATCH;
// max VPN payload
static constexpr size_t MAX_PKT = 65536;
// RX_SLOT (per-slot size of the batched receive array) is defined just after
// MAX_TUN_PKT below, since under REVPN_LOWMEM it is sized from it.

#ifdef _WIN32
// ── stdin command thread (Windows has no poll()-on-stdin like POSIX) ──────
// Both Server::run() and the interactive status/quit keys use this: a
// background thread blocking on a line read, publishing single-char
// "commands" the main loop's timer-driven poll checks between packets.
static std::atomic<char> g_stdin_cmd{0};
static void start_stdin_thread() {
    std::thread([]{
        std::string line;
        while (std::getline(std::cin, line)) {
            if (!line.empty()) g_stdin_cmd.store(line[0], std::memory_order_relaxed);
        }
    }).detach();
}
#endif

// ── Timing ────────────────────────────────────────────────────────────────────
static uint64_t now_ms() {
    using namespace std::chrono;
    return duration_cast<milliseconds>(
        steady_clock::now().time_since_epoch()).count();
}

// ── Address helpers ───────────────────────────────────────────────────────────
static std::string addrstr(const sockaddr_in& a) {
    char b[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &a.sin_addr, b, sizeof(b));
    return std::string(b) + ":" + std::to_string(ntohs(a.sin_port));
}
static std::string ip4str(uint32_t ip_net) {
    in_addr a; a.s_addr = ip_net;
    char b[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &a, b, sizeof(b));
    return b;
}

// ── Protocol v2 ───────────────────────────────────────────────────────────────
// Every datagram is one of the four frames in secure.hpp. There is no
// plaintext or "no encryption" mode, and no fallback to protocol v1.
//
// Inside a session, the first plaintext byte says what follows:
enum Inner : uint8_t {
    IN_KEEP     = 0x00, // empty — confirms a new key / answers one-way traffic
    IN_REGISTER = 0x01, // client → server: RegMsg
    IN_WELCOME  = 0x02, // server → client: WelcomeMsg
    IN_PEERS    = 0x03, // server → client: PeerEnt[]
    IN_RELAY    = 0x04, // VPN IP(4) + a whole frame for/from that client. The
                        // frame is end-to-end encrypted: the server can route
                        // it but not read or alter it.
    IN_DATA     = 0x05, // one IPv4 packet
};

// Control-box messages, client ↔ client (see secure.hpp):
enum Ctl : uint8_t {
    C_PUNCH     = 1, // PunchBody
    C_PUNCH_ACK = 2, // challenge(8), echoed from the punch it answers
    C_KA        = 3, // keeps a direct path open
    C_REACH     = 4, // AddrBody: "your packets reach me at this address" — sent
                     // via the server so a peer behind a filtering/symmetric
                     // NAT learns that its direct packets DO arrive
    C_HSREQ     = 5, // "I have no key for you, please start a handshake"
    C_TYPES     = 6,
};

struct __attribute__((packed)) RegMsg     { int32_t nat_delta; };
struct __attribute__((packed)) WelcomeMsg { uint32_t vpn_ip; uint32_t server_vpn; };
struct __attribute__((packed)) PeerEnt {
    uint8_t  pub[32];
    uint32_t vpn_ip;
    uint8_t  ip[4];      // public address as the server sees it
    uint16_t port;       // big-endian
    int32_t  nat_delta;  // measured symmetric-NAT port step (0 = unknown),
                         // see p2p_detect_nat_delta()
    uint8_t  online;
};
struct __attribute__((packed)) AddrBody  { uint8_t ip[4]; uint16_t port; };
struct __attribute__((packed)) PunchBody {
    uint64_t challenge;
    // The address this punch was SENT TO. With port prediction the sender
    // tries many ports; the receiver reports back which one got through.
    AddrBody to;
};
static constexpr size_t PEERS_PER_MSG = 24; // 24*47 bytes — fits any sane MTU

// Largest IP packet (TUN payload) ReVPN will carry — must stay >= the
// largest --mtu anyone passes, since all packet buffers are sized off this
// constant, not off whatever --mtu was actually given.
//
// 9216 covers standard jumbo frames (9000) plus headroom — the common
// ceiling for same-LAN/same-switch/DC links with jumbo frames enabled
// end-to-end. --mtu above the plain-Ethernet 1500 only helps when every hop
// on your actual path — not just this VPN — already supports the larger frame.
static constexpr size_t MAX_TUN_PKT = 9216;

// Bytes in front of an IP packet in a send buffer. A relayed packet is sealed
// twice (end to end, then for the hop to the server), and both layers are
// written in place:  [hop hdr][IN_RELAY][dst(4)][e2e hdr][IN_DATA][IP packet]
static constexpr size_t RELAY_ROOM = sec::DATA_HDR + 1 + 4;
static constexpr size_t PKT_ROOM   = RELAY_ROOM + sec::DATA_HDR + 1;
static constexpr size_t MAX_FRAME  = PKT_ROOM + MAX_TUN_PKT + 2*sec::TAG;

// Default --mtu: worst case (relayed) is 1340 + 64 + 28 (UDP/IP) = 1432 bytes
// on the wire, about what v1 produced with its default of 1380.
static constexpr int DEFAULT_MTU = 1340;

// Per-slot size for the batched receive array (recv_batch()). Under
// REVPN_LOWMEM the slots are sized to the largest real frame (~9 KB) instead
// of the 64 KB theoretical UDP maximum.
#ifdef REVPN_LOWMEM
static constexpr size_t RX_SLOT = MAX_FRAME;
#else
static constexpr size_t RX_SLOT = MAX_PKT;
#endif

using SessionPtr = std::shared_ptr<sec::Session>;

// Only IPv4 packets whose inner addresses match the authenticated sender and
// the receiving node are ever handed to a TUN device. Holding a valid key must
// not let a peer spoof another one, or reach past this node's VPN address.
static bool inner_ok(const uint8_t* pkt, size_t n, uint32_t src, uint32_t dst) {
    if (n < 20 || n > MAX_TUN_PKT || (pkt[0] >> 4) != 4) return false;
    return memcmp(pkt+12, &src, 4) == 0 && memcmp(pkt+16, &dst, 4) == 0;
}

// ── authorized_keys: who may join, and as which VPN IP ───────────────────────
//   <base64 public key>  <vpn ip>  [name]
struct AuthEntry { sec::Key pub; uint32_t vpn_ip; std::string name; };

static bool load_authorized(const std::string& path, uint32_t self_vpn,
                            std::vector<AuthEntry>& out) {
    std::ifstream f(path);
    if (!f) return false;
    std::string line; int ln = 0;
    while (std::getline(f, line)) {
        ln++;
        auto hash = line.find('#');
        if (hash != std::string::npos) line.resize(hash);
        std::istringstream is(line);
        std::string key, ip, name;
        if (!(is >> key)) continue;
        is >> ip >> name;
        AuthEntry e; in_addr a{};
        const char* bad = nullptr;
        if (!sec::from_b64(key, e.pub))                        bad = "not a valid public key";
        else if (inet_pton(AF_INET, ip.c_str(), &a) != 1 || !a.s_addr) bad = "missing or invalid VPN IP";
        else if (self_vpn && a.s_addr == self_vpn)             bad = "that VPN IP is the server's own";
        for (auto& o : out) {
            if (bad) break;
            if (o.pub == e.pub)              bad = "duplicate key";
            else if (o.vpn_ip == a.s_addr)   bad = "duplicate VPN IP";
        }
        if (bad) {
            fprintf(stderr, "[Auth] %s:%d ignored: %s\n", path.c_str(), ln, bad);
            continue;
        }
        e.vpn_ip = a.s_addr; e.name = name;
        out.push_back(std::move(e));
    }
    return true;
}

// Per-source-IP token bucket in front of the handshake, the only unauthenticated
// input that costs the server real CPU time.
struct RateLimit {
    static constexpr double RATE = 50, BURST = 100; // handshakes per second per IP
    struct B { uint32_t ip = 0; double tok = BURST; uint64_t t = 0; };
    std::mutex m; std::array<B, 4096> b; uint32_t salt = randombytes_random();
    bool allow(uint32_t ip) {
        std::lock_guard<std::mutex> lk(m);
        B& e = b[((ip ^ salt) * 2654435761u) >> 20];
        uint64_t now = now_ms();
        if (e.ip != ip) { e.ip = ip; e.tok = BURST; e.t = now; }
        e.tok = std::min(BURST, e.tok + (double)(now - e.t) * RATE / 1000.0);
        e.t = now;
        if (e.tok < 1) return false;
        e.tok -= 1; return true;
    }
};

// ── Signal ────────────────────────────────────────────────────────────────────
static volatile bool g_quit = false;
static void onsig(int) { g_quit = true; }

// ── CPU pinning + real-time priority (Linux fast path; no-op elsewhere) ──────
static void pin_thread(int cpu) {
    if (cpu < 0) return;
#ifdef __linux__
    cpu_set_t cs; CPU_ZERO(&cs); CPU_SET(cpu, &cs);
    pthread_setaffinity_np(pthread_self(), sizeof(cs), &cs);
    sched_param sp{}; sp.sched_priority = 60;
    pthread_setschedparam(pthread_self(), SCHED_FIFO, &sp);
#endif
    // Windows/macOS: skip — this is a perf tweak, not a correctness
    // requirement, and Windows thread affinity/priority APIs differ enough
    // (SetThreadAffinityMask/SetThreadPriority) that it's not worth the
    // portability risk for a "nice to have".
}

// ── Open UDP socket with SO_REUSEPORT + large buffers ────────────────────────
static int open_udp(uint16_t port, bool nonblock = true) {
#ifdef _WIN32
    SOCKET wfd = socket(AF_INET, SOCK_DGRAM, 0);
    if (wfd == INVALID_SOCKET)
        throw std::runtime_error("socket() failed: " + std::to_string(SOCK_ERRNO));
    int fd = (int)wfd;
    if (nonblock) { u_long mode = 1; ioctlsocket(wfd, FIONBIO, &mode); }
#else
    int flags = SOCK_DGRAM | SOCK_CLOEXEC | (nonblock ? SOCK_NONBLOCK : 0);
    int fd = socket(AF_INET, flags, 0);
    if (fd < 0) throw std::runtime_error("socket() failed: " +
                                          std::string(strerror(errno)));
#endif
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR,  (const char*)&one, sizeof(one));
#ifndef _WIN32
    // SO_REUSEPORT doesn't exist on Windows; SO_REUSEADDR above is enough
    // for a single-process bind, but Windows builds lose the "N sockets on
    // the same port, kernel load-balances" trick — server still works
    // correctly with --workers 1 there (or accept single-socket fan-in).
    setsockopt(fd, SOL_SOCKET, SO_REUSEPORT,  &one, sizeof(one));
#endif

    // Socket buffers. The upstream default is 64 MB each way (helps bulk
    // transfers on big hosts). On a small-RAM target that is far too much —
    // REVPN_SOCKBUF drops it to 1 MB under REVPN_LOWMEM. (The kernel clamps
    // this to net.core.{r,w}mem_max regardless.)
    int rb = REVPN_SOCKBUF; // recv buffer
    int sb = REVPN_SOCKBUF; // send buffer
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, (const char*)&rb, sizeof(rb));
    setsockopt(fd, SOL_SOCKET, SO_SNDBUF, (const char*)&sb, sizeof(sb));

    sockaddr_in b{};
    b.sin_family = AF_INET; b.sin_addr.s_addr = INADDR_ANY;
    b.sin_port   = htons(port);
    if (bind(fd, (sockaddr*)&b, sizeof(b)) < 0)
        throw std::runtime_error(
            std::string("bind() :") + std::to_string(port) +
            ": " + std::to_string(SOCK_ERRNO));
    return fd;
}

// ── Linux TUN open+configure — shared by Client and, when --vpn-ip is
// given, Server (server-as-peer mode). Same ioctls/`ip route`/TCPMSS-clamp
// as the original client-only implementation this was extracted from.
#ifdef __linux__
static int open_linux_tun(const char* vpn_ip, int prefix, int mtu,
                           const char* name, std::string& out_ifname) {
    // Standard Linux path is /dev/net/tun. Some stripped embedded/Android
    // userspaces (e.g. the HiMI 4G-modem build) expose the same TUN clone
    // device at /dev/tun instead and ship no mknod/ln to create the former.
    // Fall back to /dev/tun so no runtime node creation is needed.
    int fd = open("/dev/net/tun", O_RDWR|O_CLOEXEC|O_NONBLOCK);
    if (fd < 0) fd = open("/dev/tun", O_RDWR|O_CLOEXEC|O_NONBLOCK);
    if (fd < 0) throw std::runtime_error("open /dev/net/tun or /dev/tun (need root)");
    ifreq ifr{}; ifr.ifr_flags = IFF_TUN|IFF_NO_PI;
    strncpy(ifr.ifr_name, name, IFNAMSIZ-1);
    if (ioctl(fd, TUNSETIFF, &ifr) < 0)
        throw std::runtime_error(std::string("TUNSETIFF: ")+strerror(errno));

    int s = socket(AF_INET, SOCK_DGRAM, 0);
    { ifreq r{}; memcpy(r.ifr_name,ifr.ifr_name,IFNAMSIZ);
      auto*sa=(sockaddr_in*)&r.ifr_addr; sa->sin_family=AF_INET;
      sa->sin_addr.s_addr=inet_addr(vpn_ip); ioctl(s,SIOCSIFADDR,&r); }
    { ifreq r{}; memcpy(r.ifr_name,ifr.ifr_name,IFNAMSIZ);
      uint32_t mask=prefix?htonl(~((1u<<(32-prefix))-1)):0;
      auto*n=(sockaddr_in*)&r.ifr_netmask; n->sin_family=AF_INET;
      n->sin_addr.s_addr=mask; ioctl(s,SIOCSIFNETMASK,&r); }
    { ifreq r{}; memcpy(r.ifr_name,ifr.ifr_name,IFNAMSIZ);
      r.ifr_mtu=mtu; ioctl(s,SIOCSIFMTU,&r); }
    { ifreq r{}; memcpy(r.ifr_name,ifr.ifr_name,IFNAMSIZ);
      ioctl(s,SIOCGIFFLAGS,&r); r.ifr_flags|=IFF_UP|IFF_RUNNING;
      if(ioctl(s,SIOCSIFFLAGS,&r)<0)
          throw std::runtime_error("bring up tun failed"); }
    close(s);

    uint32_t mask=prefix?htonl(~((1u<<(32-prefix))-1)):0;
    in_addr net; net.s_addr=inet_addr(vpn_ip)&mask;
    char ns[INET_ADDRSTRLEN]; inet_ntop(AF_INET,&net,ns,sizeof(ns));
    std::string cmd="ip route add "+std::string(ns)+"/"+
        std::to_string(prefix)+" dev "+ifr.ifr_name+" 2>/dev/null||true";
    system(cmd.c_str());
    system("iptables -t mangle -C FORWARD -p tcp --tcp-flags SYN,RST SYN "
           "-j TCPMSS --set-mss 1200 2>/dev/null || "
           "iptables -t mangle -A FORWARD -p tcp --tcp-flags SYN,RST SYN "
           "-j TCPMSS --set-mss 1200 2>/dev/null || true");
    printf("[TUN] %s  ip=%s/%d  mtu=%d\n", ifr.ifr_name, vpn_ip, prefix, mtu);
    out_ifname = ifr.ifr_name;
    return fd;
}
#endif

// ── Fast UDP send ─────────────────────────────────────────────────────────────
// In AF_XDP mode there is no real per-worker socket fd to send from (RX
// arrives via the XDP ring, not a bound socket) -- run_xdp() calls
// dispatch() with fd=-1 to signal that, and every reply/forward path
// (on_register/on_data/on_punch) threads that same fd through to here
// unchanged. Route a negative fd through this thread's XdpFastPath
// instead, set once per XDP worker thread before it starts draining its
// ring, so the existing dispatch code needs no changes beyond this.
#ifdef WITH_XDP
static thread_local XdpWorker* tls_xdp_worker = nullptr;
#endif
static inline void usend(int fd, const void* d, size_t n,
                          const sockaddr_in& dst) {
#ifdef WITH_XDP
    if (fd < 0) {
        if (tls_xdp_worker) tls_xdp_worker->send(d, n, dst);
        return;
    }
#endif
#ifdef _WIN32
    sendto(fd, (const char*)d, (int)n, 0, (const sockaddr*)&dst, sizeof(dst));
#else
    sendto(fd, d, n, MSG_DONTWAIT | MSG_NOSIGNAL,
           (const sockaddr*)&dst, sizeof(dst));
#endif
}

// ============================================================================
// SERVER — bridge/relay, multi-threaded with SO_REUSEPORT
// ============================================================================
struct Server {
    // One entry per line of authorized_keys, connected or not.
    struct CPeer {
        sec::Key    pub{};
        uint32_t    vpn_ip = 0;
        std::string name;

        std::mutex  m;                       // guards everything down to last_seen
        sockaddr_in addr{};                  // last authenticated source address
        sockaddr_in announced{};             // address last told to other clients
        int32_t     nat_delta = 0;
        bool        online = false;
        uint64_t    last_stamp = 0;          // newest handshake stamp (anti-replay)
        SessionPtr  cur, prev, next;         // next = not yet confirmed by the client
        std::atomic<uint64_t> last_seen{0};
    };
    using PeerPtr = std::shared_ptr<CPeer>;
    struct Ref { PeerPtr peer; SessionPtr ses; };

    uint16_t    bind_port;
    int         n_workers;
    std::string xdp_ifname;          // e.g. "eth0" — empty = recvmmsg
    bool        xdp_force_copy = false;

    sec::Identity me;
    std::string   auth_path;
    std::string   auth_sig;          // mtime+size of auth_path when last loaded

    // Optional: server also joins the mesh as a peer, reachable at its own
    // VPN IP (e.g. so clients can reach the server host itself, not just
    // each other). Off by default — pure bridge — enabled with --vpn-ip on
    // the server CLI. Linux uses open_linux_tun(); Windows uses Wintun (same
    // backend as client/decentralized mode).
    uint32_t    self_vpn_ip   = 0;    // network byte order; 0 = disabled
    int         tun_fd        = -1;
    std::thread self_tun_thread;
#ifdef _WIN32
    void* wintun_adapter = nullptr;
    void* wintun_session = nullptr;
#endif

    // Routing tables — many readers, rare writers.
    // Lock order: tbl_mtx first, then a CPeer::m. Never the other way round.
    mutable std::shared_mutex tbl_mtx;
    std::unordered_map<sec::Key, PeerPtr, sec::KeyHash> by_key;
    std::unordered_map<uint32_t, PeerPtr>               by_vpn;
    std::unordered_map<uint32_t, Ref>                   by_idx; // session index

    RateLimit             limiter;
    std::atomic<uint64_t> t_reject_log{0};

    // Per-worker socket FDs (SO_REUSEPORT — kernel hashes packets across them)
    std::vector<int> worker_fds;

    std::atomic<uint64_t> stat_rx{0}, stat_fwd{0};
    std::atomic<bool>     running{true};

    static constexpr uint64_t CLIENT_TTL  = 30000;

    // ── Authorization ────────────────────────────────────────────────────────
    static std::string file_sig(const std::string& p) {
        struct stat st{};
        if (stat(p.c_str(), &st) != 0) return "";
        std::string s = std::to_string((long long)st.st_mtime) + "/" +
                        std::to_string((long long)st.st_size);
#ifdef __linux__
        s += "/" + std::to_string((long)st.st_mtim.tv_nsec) + "/" +
             std::to_string((unsigned long)st.st_ino);
#endif
        return s;
    }

    // Re-read authorized_keys when it changes. Removing a line disconnects
    // that device within seconds — no restart needed.
    void reload_auth() {
        std::string sig = file_sig(auth_path);
        if (sig == auth_sig) return;
        std::vector<AuthEntry> list;
        if (sig.empty() || !load_authorized(auth_path, self_vpn_ip, list)) {
            fprintf(stderr, "[Auth] can't read %s — keeping the current device list\n",
                    auth_path.c_str());
            auth_sig = sig;
            return;
        }
        auth_sig = sig;

        std::unique_lock<std::shared_mutex> lk(tbl_mtx);
        std::unordered_map<sec::Key, const AuthEntry*, sec::KeyHash> want;
        for (auto& e : list) want[e.pub] = &e;
        for (auto it = by_key.begin(); it != by_key.end(); ) {
            auto w = want.find(it->first);
            if (w != want.end() && w->second->vpn_ip == it->second->vpn_ip) { ++it; continue; }
            PeerPtr p = it->second;
            printf("[Auth] - Removed vpn=%-16s  %s\n", ip4str(p->vpn_ip).c_str(), p->name.c_str());
            by_vpn.erase(p->vpn_ip);
            for (auto ix = by_idx.begin(); ix != by_idx.end(); )
                ix = ix->second.peer == p ? by_idx.erase(ix) : std::next(ix);
            it = by_key.erase(it);
        }
        for (auto& e : list) {
            if (by_key.count(e.pub)) continue;
            auto p = std::make_shared<CPeer>();
            p->pub = e.pub; p->vpn_ip = e.vpn_ip; p->name = e.name;
            by_key[e.pub] = p; by_vpn[e.vpn_ip] = p;
        }
        printf("[Auth] %zu authorized device(s) from %s\n", by_key.size(), auth_path.c_str());
    }

    // ── Sending ──────────────────────────────────────────────────────────────
    // `buf` holds n plaintext bytes at DATA_HDR, with TAG bytes free after them.
    bool send_in(CPeer& p, uint8_t* buf, size_t n, int fd) {
        SessionPtr s; sockaddr_in to;
        { std::lock_guard<std::mutex> lk(p.m); s = p.cur; to = p.addr; }
        if (!s) return false;
        size_t len = s->seal(buf, n);
        if (!len) return false;
        usend(fd, buf, len, to);
        return true;
    }

    // ── Handshake ────────────────────────────────────────────────────────────
    void on_init(const uint8_t* buf, size_t len, const sockaddr_in& from, int fd) {
        // Cheapest checks first. Anything that fails gets no reply at all, so
        // a scanner can't even tell that a VPN is listening here.
        if (!sec::mac1_ok(me.pub, buf, len)) return;
        if (!limiter.allow(from.sin_addr.s_addr)) return;
        sec::HsResp hs;
        if (!sec::read_init(me, buf, len, hs)) return;

        PeerPtr p;
        { std::shared_lock<std::shared_mutex> lk(tbl_mtx);
          auto it = by_key.find(hs.rs);
          if (it != by_key.end()) p = it->second; }
        if (!p) {
            uint64_t now = now_ms(), last = t_reject_log.load();
            if (now - last > 5000 && t_reject_log.compare_exchange_strong(last, now))
                printf("[Auth] Rejected unknown device %s from %s\n"
                       "       (to allow it, add a line to %s: <that key> <vpn ip> <name>)\n",
                       sec::b64(hs.rs).c_str(), addrstr(from).c_str(), auth_path.c_str());
            return;
        }
        { std::lock_guard<std::mutex> lk(p->m);
          if (hs.stamp <= p->last_stamp) return;   // replayed or out of order
          p->last_stamp = hs.stamp; }

        auto ses = std::make_shared<sec::Session>();
        uint8_t out[sec::RESP_LEN];
        {
            std::unique_lock<std::shared_mutex> lk(tbl_mtx);
            auto it = by_key.find(hs.rs);
            if (it == by_key.end() || it->second != p) return; // revoked meanwhile
            uint32_t idx;
            do idx = randombytes_random(); while (!idx || by_idx.count(idx));
            if (!sec::make_resp(hs, idx, out, *ses)) return;
            std::lock_guard<std::mutex> plk(p->m);
            if (p->next) by_idx.erase(p->next->local_idx);
            // Not used for sending, and p->addr not touched, until the client
            // proves it holds the keys by sending something under them.
            p->next = ses;
            by_idx[idx] = Ref{p, ses};
        }
        usend(fd, out, sizeof(out), from);
    }

    // ── Session traffic ──────────────────────────────────────────────────────
    void on_session(uint8_t* buf, size_t len, const sockaddr_in& from, int fd) {
        if (len < sec::DATA_HDR + 1 + sec::TAG) return;
        Ref r;
        { std::shared_lock<std::shared_mutex> lk(tbl_mtx);
          auto it = by_idx.find(sec::get32(buf+1));
          if (it == by_idx.end()) return;
          r = it->second; }
        size_t n = 0; bool newest = false;
        if (!r.ses->open(buf, len, n, newest) || !n) return;

        CPeer& p = *r.peer;
        SessionPtr dead;
        {
            std::lock_guard<std::mutex> lk(p.m);
            if (r.ses == p.next) {
                dead = p.prev; p.prev = p.cur; p.cur = p.next; p.next = nullptr;
            }
            // Roaming: follow the client's address, but only for the newest
            // packet of the current key, so replays and stragglers can't.
            if (r.ses == p.cur && newest) p.addr = from;
        }
        p.last_seen.store(now_ms(), std::memory_order_relaxed);
        if (dead) {
            std::unique_lock<std::shared_mutex> lk(tbl_mtx);
            by_idx.erase(dead->local_idx);
        }

        uint8_t* pt = buf + sec::DATA_HDR;
        switch ((Inner)pt[0]) {
        case IN_REGISTER: if (n >= 1+sizeof(RegMsg)) on_register(r.peer, pt+1, fd); break;
        case IN_RELAY:    on_relay(p, buf, n, fd); break;
        case IN_DATA:
            stat_rx.fetch_add(len, std::memory_order_relaxed);
            if (self_vpn_ip && inner_ok(pt+1, n-1, p.vpn_ip, self_vpn_ip)) {
                self_tun_write(pt+1, n-1);
                stat_fwd.fetch_add(len, std::memory_order_relaxed);
            }
            break;
        default: break;
        }
    }

    static PeerEnt entry_for(CPeer& c) { // call with c.m held
        PeerEnt e{};
        memcpy(e.pub, c.pub.data(), 32);
        e.vpn_ip = c.vpn_ip; e.online = c.online ? 1 : 0;
        if (c.online) {
            memcpy(e.ip, &c.addr.sin_addr, 4);
            e.port = c.addr.sin_port; e.nat_delta = c.nat_delta;
        }
        return e;
    }

    void on_register(const PeerPtr& p, const uint8_t* body, int fd) {
        RegMsg rm; memcpy(&rm, body, sizeof(rm));
        bool announce; PeerEnt mine;
        {
            std::lock_guard<std::mutex> lk(p->m);
            bool came = !p->online;
            p->online = true; p->nat_delta = rm.nat_delta;
            announce = came || p->announced.sin_addr.s_addr != p->addr.sin_addr.s_addr
                            || p->announced.sin_port != p->addr.sin_port;
            p->announced = p->addr;
            mine = entry_for(*p);
            if (came)
                printf("[Server] + Client  vpn=%-16s  pub=%-24s  %s\n",
                       ip4str(p->vpn_ip).c_str(), addrstr(p->addr).c_str(), p->name.c_str());
        }

        // The reply lists every authorized device, online or not. A client
        // drops peers that stop being listed, which is how revocation reaches
        // direct client-to-client links.
        std::vector<PeerPtr> others; std::vector<PeerEnt> ents;
        {
            std::shared_lock<std::shared_mutex> lk(tbl_mtx);
            for (auto& [ip, c] : by_vpn) {
                if (c == p) continue;
                std::lock_guard<std::mutex> plk(c->m);
                ents.push_back(entry_for(*c));
                if (c->online) others.push_back(c);
            }
        }
        uint8_t out[sec::DATA_HDR + 1 + PEERS_PER_MSG*sizeof(PeerEnt) + sec::TAG];
        uint8_t* pt = out + sec::DATA_HDR;
        WelcomeMsg w{p->vpn_ip, self_vpn_ip};
        pt[0] = IN_WELCOME; memcpy(pt+1, &w, sizeof(w));
        send_in(*p, out, 1+sizeof(w), fd);
        for (size_t i = 0; i < ents.size(); i += PEERS_PER_MSG) {
            size_t k = std::min(PEERS_PER_MSG, ents.size() - i);
            pt[0] = IN_PEERS; memcpy(pt+1, &ents[i], k*sizeof(PeerEnt));
            send_in(*p, out, 1 + k*sizeof(PeerEnt), fd);
        }
        if (announce)
            for (auto& c : others) {
                pt[0] = IN_PEERS; memcpy(pt+1, &mine, sizeof(mine));
                send_in(*c, out, 1+sizeof(mine), fd);
            }
    }

    // Client → client via us. Only the hop encryption is ours; the frame
    // inside is sealed between the two clients. Re-sealed in place.
    void on_relay(CPeer& src, uint8_t* buf, size_t n, int fd) {
        uint8_t* pt = buf + sec::DATA_HDR;
        if (n < 1+4+1 || pt[5] < sec::F_INIT || pt[5] > sec::F_DATA) return;
        size_t wire = sec::DATA_HDR + n + sec::TAG;
        stat_rx.fetch_add(wire, std::memory_order_relaxed);
        uint32_t dst; memcpy(&dst, pt+1, 4);
        PeerPtr d;
        { std::shared_lock<std::shared_mutex> lk(tbl_mtx);
          auto it = by_vpn.find(dst);
          if (it == by_vpn.end()) return;
          d = it->second; }
        if (d.get() == &src) return;
        { std::lock_guard<std::mutex> lk(d->m); if (!d->online) return; }
        memcpy(pt+1, &src.vpn_ip, 4); // authenticated source, not client-supplied
        if (send_in(*d, buf, n, fd)) stat_fwd.fetch_add(wire, std::memory_order_relaxed);
    }

    // ── Server-as-peer: own TUN device, reachable at self_vpn_ip ──────────────
    void setup_self_tun(const char* vpn_ip, int prefix, int mtu) {
#ifdef __linux__
        std::string ifname;
        tun_fd = open_linux_tun(vpn_ip, prefix, mtu, "tun0", ifname);
        self_vpn_ip  = inet_addr(vpn_ip);
#elif defined(_WIN32)
        if (!g_wintun.load())
            throw std::runtime_error(
                "wintun.dll not found (or missing expected exports). "
                "Download it from https://www.wintun.net/ and place "
                "wintun.dll next to ReVPN-engine.exe, then run as "
                "Administrator.");

        GUID guid{};
        CoCreateGuid(&guid);
        wintun_adapter = g_wintun.CreateAdapter(L"ReVPNS0", L"ReVPN-Server", &guid);
        if (!wintun_adapter)
            throw std::runtime_error(
                "WintunCreateAdapter failed (GetLastError=" +
                std::to_string(GetLastError()) + ") — need Administrator?");

        wintun_session = g_wintun.StartSession(wintun_adapter, 0x400000);
        if (!wintun_session) {
            g_wintun.CloseAdapter(wintun_adapter); wintun_adapter = nullptr;
            throw std::runtime_error(
                "WintunStartSession failed (GetLastError=" +
                std::to_string(GetLastError()) + ")");
        }

        uint32_t mask = prefix ? htonl(~((1u<<(32-prefix))-1)) : 0;
        in_addr m{}; m.s_addr = mask;
        char maskbuf[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &m, maskbuf, sizeof(maskbuf));
        std::string ipcmd = std::string("netsh interface ip set address ") +
            "name=\"ReVPNS0\" static " + vpn_ip + " " + maskbuf;
        system(ipcmd.c_str());
        std::string mtucmd = "netsh interface ipv4 set subinterface "
            "\"ReVPNS0\" mtu=" + std::to_string(mtu) + " store=persistent";
        system(mtucmd.c_str());

        printf("[TUN] ReVPNS0 (Wintun)  ip=%s/%d  mtu=%d\n", vpn_ip, prefix, mtu);

        self_vpn_ip  = inet_addr(vpn_ip);
#else
        (void)vpn_ip; (void)prefix; (void)mtu;
        throw std::runtime_error(
            "server --vpn-ip (server-as-peer) needs a TUN device, which "
            "this build does not support on this OS yet. Run the server "
            "under Linux/WSL2/Windows, or omit --vpn-ip for plain relay mode.");
#endif
    }

    // Hands a plaintext IP packet to whichever TUN backend this OS has.
    void self_tun_write(const uint8_t* pkt, size_t n) {
#ifdef __linux__
        write(tun_fd, pkt, n);
#elif defined(_WIN32)
        uint8_t* p = g_wintun.AllocateSendPacket(wintun_session, (DWORD)n);
        if (!p) return; // ring full — drop, same as a blocked write() would
        memcpy(p, pkt, n);
        g_wintun.SendPacket(wintun_session, p);
#else
        (void)pkt; (void)n; // unreachable — no TUN backend on this build
#endif
    }

    // Server-originated traffic: TUN -> a client. `buf` has DATA_HDR+1 bytes
    // of room before the packet, which starts at buf+DATA_HDR+1.
    void send_self(uint8_t* buf, size_t len) {
        const uint8_t* pkt = buf + sec::DATA_HDR + 1;
        if (len < 20 || len > MAX_TUN_PKT || (pkt[0] >> 4) != 4 || worker_fds.empty()) return;
        uint32_t dst; memcpy(&dst, pkt+16, 4);
        if (!inner_ok(pkt, len, self_vpn_ip, dst)) return;
        PeerPtr p;
        { std::shared_lock<std::shared_mutex> lk(tbl_mtx);
          auto it = by_vpn.find(dst);
          if (it == by_vpn.end()) return;
          p = it->second; }
        buf[sec::DATA_HDR] = IN_DATA;
        send_in(*p, buf, 1+len, worker_fds[0]);
    }

    void self_tun_reader() {
#ifdef __linux__
        // Event-driven, not a busy-sleep loop: poll() blocks until tun_fd
        // is actually readable (or up to 200ms, just so running==false is
        // noticed promptly on shutdown) instead of waking every 2ms to
        // check — that 2ms ceiling was adding its own worst-case latency
        // to server-as-peer's own outbound traffic, same category of bug
        // as the client/decentralized loops' old fixed poll timeout.
        static uint8_t buf[65536];
        constexpr size_t ROOM = sec::DATA_HDR + 1;
        pollfd pfd{ tun_fd, POLLIN, 0 };
        while (running.load(std::memory_order_relaxed)) {
            int ready = poll(&pfd, 1, 200);
            if (ready < 0) { if (errno == EINTR) continue; break; }
            if (ready == 0) continue; // timeout, just re-check running

            while (true) {
                ssize_t r = read(tun_fd, buf+ROOM, sizeof(buf)-ROOM-sec::TAG);
                if (r <= 0) {
                    if (r < 0 && errno != EAGAIN && errno != EWOULDBLOCK) goto linux_done;
                    break;
                }
                send_self(buf, (size_t)r);
            }
        }
        linux_done:;
#elif defined(_WIN32)
        // Same idea on Windows: wait on Wintun's real read-wait event
        // instead of Sleep(2)-ing between checks.
        static uint8_t buf[sec::DATA_HDR + 1 + MAX_TUN_PKT + sec::TAG];
        HANDLE hTunEvt = g_wintun.GetReadWaitEvent(wintun_session);
        while (running.load(std::memory_order_relaxed)) {
            WaitForSingleObject(hTunEvt, 200); // 200ms just to re-check running
            for (;;) {
                DWORD sz = 0;
                uint8_t* pkt = g_wintun.ReceivePacket(wintun_session, &sz);
                if (!pkt) break;
                if (sz <= MAX_TUN_PKT) {
                    memcpy(buf + sec::DATA_HDR + 1, pkt, sz);
                    send_self(buf, sz);
                }
                g_wintun.ReleaseReceivePacket(wintun_session, pkt);
            }
        }
#endif
    }

    // ── Per-packet dispatch ───────────────────────────────────────────────────
    // `buf` is decrypted and re-encrypted in place.
    void dispatch(uint8_t* buf, size_t len, const sockaddr_in& from, int fd) {
        if (!len) return;
        switch (buf[0]) {
        case sec::F_DATA: on_session(buf, len, from, fd); break;
        case sec::F_INIT: on_init(buf, len, from, fd);    break;
        default: break; // includes every protocol v1 packet type
        }
    }

    // ── Worker thread: poll → recvmmsg(DONTWAIT) → dispatch ─────────────────
    // FIX3: Use poll() with 100ms timeout so workers check running flag
    // regularly and exit cleanly. No blocking recvmmsg, no dummy packets needed.
    void worker_loop(int fd, int cpu_hint) {
        pin_thread(cpu_hint);

        static thread_local uint8_t    bufs[BATCH][RX_SLOT];
        static thread_local sockaddr_in addrs[BATCH];
#ifdef __linux__
        static thread_local iovec   iovs[BATCH];
        static thread_local mmsghdr msgs[BATCH];
        memset(msgs, 0, sizeof(msgs));
        for (int i = 0; i < BATCH; i++) {
            iovs[i].iov_base            = bufs[i];
            iovs[i].iov_len             = RX_SLOT;
            msgs[i].msg_hdr.msg_iov     = &iovs[i];
            msgs[i].msg_hdr.msg_iovlen  = 1;
            msgs[i].msg_hdr.msg_name    = &addrs[i];
            msgs[i].msg_hdr.msg_namelen = sizeof(sockaddr_in);
        }
#endif

#ifdef _WIN32
        pollfd pfd{ (SOCKET)fd, POLLIN, 0 };
#else
        pollfd pfd{ fd, POLLIN, 0 };
#endif

        while (running.load(std::memory_order_relaxed)) {
            // Wait up to 100ms — allows timely response to running=false
            int ready = poll(&pfd, 1, 100);
            if (ready < 0) {
#ifndef _WIN32
                if (errno == EINTR) continue;
#endif
                break;
            }
            if (ready == 0) continue; // timeout, check running and loop

            // Drain all available packets in one batch (non-blocking)
#ifdef __linux__
            while (true) {
                for (int i = 0; i < BATCH; i++)
                    msgs[i].msg_hdr.msg_namelen = sizeof(sockaddr_in);

                int n = recvmmsg(fd, msgs, BATCH, MSG_DONTWAIT, nullptr);
                if (n <= 0) break; // EAGAIN = buffer empty

                for (int i = 0; i < n; i++)
                    dispatch(bufs[i],
                             msgs[i].msg_len, addrs[i], fd);
            }
#else
            // Portable fallback (Windows/macOS/etc): one recvfrom() per
            // packet instead of one recvmmsg() per batch — functionally
            // identical, just more syscalls under heavy load.
            for (int i = 0; i < BATCH; i++) {
                socklen_t alen = sizeof(addrs[0]);
#ifdef _WIN32
                int n = recvfrom(fd, (char*)bufs[0], (int)RX_SLOT, 0,
                                  (sockaddr*)&addrs[0], &alen);
#else
                ssize_t n = recvfrom(fd, bufs[0], RX_SLOT, MSG_DONTWAIT,
                                      (sockaddr*)&addrs[0], &alen);
#endif
                if (n <= 0) break;
                dispatch(bufs[0], (size_t)n, addrs[0], fd);
            }
#endif
        }
    }

    // ── Cleanup thread ────────────────────────────────────────────────────────
    void cleanup_loop() {
        int tick = 0;
        while (running.load()) {
            std::this_thread::sleep_for(std::chrono::milliseconds(200));
            if (++tick % 10) continue;      // every 2 s
            reload_auth();
            uint64_t now = now_ms();
            std::unique_lock<std::shared_mutex> lk(tbl_mtx);
            for (auto& [key, p] : by_key) {
                std::lock_guard<std::mutex> plk(p->m);
                if (p->online && now - p->last_seen.load(std::memory_order_relaxed) > CLIENT_TTL) {
                    printf("[Server] - Expired vpn=%-16s  pub=%s\n",
                           ip4str(p->vpn_ip).c_str(), addrstr(p->addr).c_str());
                    p->online = false;
                }
                // Forget dead keys, so they can't be recovered from memory later
                for (SessionPtr* s : {&p->cur, &p->prev, &p->next}) {
                    if (!*s) continue;
                    uint64_t max = s == &p->next ? 30000 : sec::REJECT_MS;
                    if ((*s)->age() < max) continue;
                    by_idx.erase((*s)->local_idx);
                    s->reset();
                }
            }
        }
    }

    void print_status() {
        std::shared_lock<std::shared_mutex> lk(tbl_mtx);
        uint64_t now = now_ms();
        std::string rows; size_t on = 0;
        for (auto& [ip, c] : by_vpn) {
            std::lock_guard<std::mutex> plk(c->m);
            if (!c->online) continue;
            on++;
            char b[200];
            snprintf(b, sizeof(b), "         vpn=%-16s  pub=%-24s  idle=%llus  %.40s\n",
                     ip4str(c->vpn_ip).c_str(), addrstr(c->addr).c_str(),
                     (unsigned long long)((now-c->last_seen.load())/1000), c->name.c_str());
            rows += b;
        }
        printf("[Server] clients=%zu/%zu  rx=%llu B  fwd=%llu B\n%s", on, by_key.size(),
               (unsigned long long)stat_rx.load(), (unsigned long long)stat_fwd.load(),
               rows.c_str());
    }

#ifdef WITH_XDP
    void run_xdp() {
        // Compile BPF program
        // Kept next to the engine binary (where CMake puts it), not in /tmp:
        // this gets loaded into the kernel as root, so no other user may be
        // able to plant or swap it.
        char exe[4096]; ssize_t en = readlink("/proc/self/exe", exe, sizeof(exe)-1);
        std::string obj(exe, en > 0 ? (size_t)en : 0);
        obj = obj.substr(0, obj.rfind('/') + 1) + "xdp_kern.o";
        if (access("xdp_kern.c", R_OK) == 0) {
            // linux/bpf.h transitively needs asm/types.h, which plain
            // /usr/include doesn't carry -- it lives under the
            // architecture-specific multiarch include dir (e.g.
            // /usr/include/x86_64-linux-gnu). Without it clang fails with
            // "asm/types.h file not found" on Debian/Ubuntu (matches
            // CMakeLists.txt's DEB_HOST_MULTIARCH detection for the
            // build-time xdp_kern.o target).
            std::string arch_inc = "x86_64-linux-gnu";
            FILE* fp = popen("dpkg-architecture -qDEB_HOST_MULTIARCH 2>/dev/null", "r");
            if (fp) {
                char buf[128] = {};
                if (fgets(buf, sizeof(buf), fp)) {
                    size_t n = strlen(buf);
                    while (n && (buf[n-1] == '\n' || buf[n-1] == '\r')) buf[--n] = '\0';
                    if (n) arch_inc = buf;
                }
                pclose(fp);
            }
            std::string cc = "clang -O2 -g -target bpf -I/usr/include -I/usr/include/" +
                arch_inc + " -c xdp_kern.c -o '" + obj + "' 2>&1";
            if (system(cc.c_str()) != 0) {
                fprintf(stderr,"[XDP] compile failed, fallback to recvmmsg\n");
                xdp_ifname=""; run(); return;
            }
        } else if (access(obj.c_str(), R_OK) != 0) {
            fprintf(stderr, "[XDP] xdp_kern.c not found in current directory and "
                    "%s doesn't already exist -- run meshvpn from the directory "
                    "containing xdp_kern.c, or pre-build it there.\n", obj.c_str());
            xdp_ifname=""; run(); return;
        }
        // Load XDP program + get xsk_map fd
        int xsk_map_fd = -1;
        try {
            xsk_map_fd = XdpLoader::load(xdp_ifname, obj, bind_port);
        } catch (const std::exception& e) {
            fprintf(stderr,"[XDP] %s — fallback to recvmmsg\n", e.what());
            xdp_ifname=""; run(); return;
        }

        // dispatch() works in place, and the ring's memory isn't ours to change
        auto dispatch_fn = [this](const uint8_t* b, size_t l, const sockaddr_in& f) {
            static thread_local uint8_t copy[RX_SLOT];
            if (l > sizeof(copy)) return;
            memcpy(copy, b, l);
            dispatch(copy, l, f, -1);
        };

        std::vector<std::unique_ptr<XdpWorker>> workers;
        std::vector<std::thread> threads;
        for (int q = 0; q < n_workers; q++) {
            workers.push_back(std::make_unique<XdpWorker>(
                xdp_ifname, (uint32_t)q, xsk_map_fd,
                dispatch_fn, xdp_force_copy));
            threads.emplace_back([&w=*workers.back(),
                                   &r=this->running, q]{
                tls_xdp_worker = &w; // dispatch()'s usend(fd=-1, ...) sends via this
                w.run(r, q+1);
            });
        }
        std::thread cleaner([this]{ cleanup_loop(); });

        pollfd sfd={STDIN_FILENO, POLLIN, 0}; uint64_t t_s=0;
        while (!g_quit) {
            poll(&sfd,1,2000);
            if (sfd.revents & POLLIN) {
                char ln[32]={};
                if (read(STDIN_FILENO,ln,sizeof(ln)-1)==0) sfd.fd=-1; // EOF: stop polling it
                if (ln[0]=='s'||ln[0]=='S') print_status();
                if (ln[0]=='q'||ln[0]=='Q') g_quit=true;
            }
            if (now_ms()-t_s>=10000) { print_status(); t_s=now_ms(); }
        }
        running.store(false);
        for (auto& t:threads) t.join();
        cleaner.join();
        XdpLoader::detach(xdp_ifname);
        if (xsk_map_fd>=0) close(xsk_map_fd);
    }
#endif

    void run() {
        printf("\n[Server] Starting %d workers on :%u  [%s]\n\n",
               n_workers, bind_port,
               xdp_ifname.empty() ? "recvmmsg" : ("XDP:"+xdp_ifname).c_str());
        printf("Keys: s=status  q=quit\n\n");
#ifdef _WIN32
        start_stdin_thread();
#else
        fcntl(STDIN_FILENO, F_SETFL, fcntl(STDIN_FILENO,F_GETFL)|O_NONBLOCK);
#endif
#ifdef WITH_XDP
        if (!xdp_ifname.empty()) { run_xdp(); return; }
#endif
        // Open N sockets on same port with SO_REUSEPORT
        // Linux kernel load-balances incoming packets across them
        // FIX3: nonblocking — workers use poll(100ms) + recvmmsg(DONTWAIT)
        for (int i = 0; i < n_workers; i++) {
            worker_fds.push_back(open_udp(bind_port, /*nonblock=*/true));
            printf("[Server] Worker %d: fd=%d\n", i, worker_fds.back());
        }

        if (self_vpn_ip) self_tun_thread = std::thread([this]{ self_tun_reader(); });

        // Start workers
        std::vector<std::thread> threads;
        for (int i = 0; i < n_workers; i++)
            threads.emplace_back([this, i]{ worker_loop(worker_fds[i], i+1); });

        // Cleanup thread
        std::thread cleaner([this]{ cleanup_loop(); });

        // Main thread: stdin + status
        uint64_t t_status = 0;
#ifdef _WIN32
        while (!g_quit) {
            char cmd = g_stdin_cmd.exchange(0, std::memory_order_relaxed);
            if (cmd == 's' || cmd == 'S') print_status();
            if (cmd == 'q' || cmd == 'Q') g_quit = true;
            if (now_ms() - t_status >= 10000) { print_status(); t_status = now_ms(); }
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
#else
        pollfd sfd = {STDIN_FILENO, POLLIN, 0};
        while (!g_quit) {
            poll(&sfd, 1, 2000);
            if (sfd.revents & POLLIN) {
                char line[32]={};
                ssize_t r = read(STDIN_FILENO, line, sizeof(line)-1);
                if (r == 0) sfd.fd = -1; // EOF (systemd, </dev/null): don't spin on it
                if (r > 0) {
                    switch (line[0]) {
                    case 's': case 'S': print_status(); break;
                    case 'q': case 'Q': g_quit = true; break;
                    default: break;
                    }
                }
            }
            if (now_ms() - t_status >= 10000) {
                print_status(); t_status = now_ms();
            }
        }
#endif

        running.store(false);
        // Workers use poll(100ms) so they will exit within 100ms of
        // running=false — no dummy packets needed.
        for (auto& t : threads) t.join();
        cleaner.join();
        for (int fd : worker_fds) CLOSESOCK(fd);
#ifdef __linux__
        // tun_fd is O_NONBLOCK, so self_tun_reader() only ever blocks in
        // its own 2ms usleep — it notices running=false and exits quickly,
        // no need to close the fd from here to unblock it.
        if (self_tun_thread.joinable()) self_tun_thread.join();
        if (tun_fd >= 0) close(tun_fd);
#elif defined(_WIN32)
        if (self_tun_thread.joinable()) self_tun_thread.join();
        if (wintun_session) g_wintun.EndSession(wintun_session);
        if (wintun_adapter) g_wintun.CloseAdapter(wintun_adapter);
#endif
        print_status();
    }
};

// True for RFC1918 private ranges + the shared/CGNAT range (100.64.0.0/10,
// common on carrier NAT and some mobile hotspots) + link-local. Used to
// recognize a "closer than the public internet" path even when it isn't
// the exact LAN candidate either side exchanged — e.g. two peers sharing
// a phone hotspot can end up talking through an intermediate address
// neither of them declared (the hotspot's own NAT between its tether and
// Wi-Fi segments), which is still worth preferring over the public one.
bool p2p_is_private_ipv4(uint32_t be_addr) {
    uint32_t h = ntohl(be_addr);
    return ((h & 0xFF000000) == 0x0A000000)    ||  // 10.0.0.0/8
           ((h & 0xFFF00000) == 0xAC100000)    ||  // 172.16.0.0/12
           ((h & 0xFFFF0000) == 0xC0A80000)    ||  // 192.168.0.0/16
           ((h & 0xFFC00000) == 0x64400000)    ||  // 100.64.0.0/10 (CGNAT)
           ((h & 0xFFFF0000) == 0xA9FE0000);       // 169.254.0.0/16 (link-local)
}

// ── STUN + symmetric-NAT port-prediction helpers ─────────────────────────────
// Shared by BOTH P2P paths: `--mode client --comm p2p` (server-as-peer —
// the server introduces two clients via PEER_INFO, then they punch direct)
// and `--mode decentralized` (no server — peers exchange hand-copied
// tokens instead). Living here, above Client, lets Client::do_register()
// call p2p_detect_nat_delta() too, so the server-introduced P2P path gets
// the same wide/common-port punch prediction as decentralized mode — see
// PeerEnt::nat_delta and tick_p2p()'s use of it.
#define P2P_MAGIC_COOKIE 0x2112A442
#define P2P_STUN_SERVER_IP "74.125.250.129" // stun.l.google.com, one of several A records
#define P2P_STUN_SERVER_PORT 19302

// Best-effort local (LAN-facing) IPv4 address, for the hairpin-NAT fallback
// above. UDP connect() just picks a route/source address via the routing
// table — no packet is actually sent to 8.8.8.8.
std::string p2p_get_local_ip() {
    int s = (int)socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0) return "";
    sockaddr_in remote{};
    remote.sin_family = AF_INET;
    remote.sin_port   = htons(53);
    remote.sin_addr.s_addr = inet_addr("8.8.8.8");
    if (connect(s, (sockaddr*)&remote, sizeof(remote)) != 0) { CLOSESOCK(s); return ""; }
    sockaddr_in local{};
    socklen_t len = sizeof(local);
    if (getsockname(s, (sockaddr*)&local, &len) != 0) { CLOSESOCK(s); return ""; }
    CLOSESOCK(s);
    char buf[INET_ADDRSTRLEN];
    if (!inet_ntop(AF_INET, &local.sin_addr, buf, sizeof(buf))) return "";
    return std::string(buf);
}

bool p2p_parse_stun_response(const uint8_t* resp, size_t len, std::string& ip_out, uint16_t& port_out) {
    if (len < 20) return false;
    size_t pos = 20;
    while (pos + 4 <= len) {
        uint16_t type = ntohs(*(uint16_t*)(resp + pos));
        uint16_t length = ntohs(*(uint16_t*)(resp + pos + 2));
        if (pos + 4 + length > len) break;
        if (type == 0x0020 && length >= 8) { // XOR-MAPPED-ADDRESS
            const uint8_t* value = resp + pos + 4;
            if (value[1] != 0x01) return false; // IPv4 family
            uint16_t xport = ntohs(*(uint16_t*)(value + 2)) ^ (P2P_MAGIC_COOKIE >> 16);
            uint32_t xip = ntohl(*(uint32_t*)(value + 4)) ^ P2P_MAGIC_COOKIE;
            struct in_addr addr;
            addr.s_addr = htonl(xip);
            char ip[INET_ADDRSTRLEN];
            inet_ntop(AF_INET, &addr, ip, sizeof(ip));
            ip_out = ip;
            port_out = xport;
            return true;
        }
        pos += 4 + length;
    }
    return false;
}

bool p2p_get_public_address(std::string& ip_out, uint16_t& port_out, int sock) {
    struct sockaddr_in stun_addr{};
    stun_addr.sin_family = AF_INET;
    stun_addr.sin_port = htons(P2P_STUN_SERVER_PORT);
    inet_pton(AF_INET, P2P_STUN_SERVER_IP, &stun_addr.sin_addr);

    uint8_t req[20] = {0};
    req[0] = 0x00; req[1] = 0x01; // Binding Request
    req[4] = (P2P_MAGIC_COOKIE >> 24) & 0xFF;
    req[5] = (P2P_MAGIC_COOKIE >> 16) & 0xFF;
    req[6] = (P2P_MAGIC_COOKIE >> 8) & 0xFF;
    req[7] = P2P_MAGIC_COOKIE & 0xFF;
    randombytes_buf(req+8, 12); // transaction ID: unguessable, so replies can't be forged blind

    if (sendto(sock, (const char*)req, sizeof(req), 0, (sockaddr*)&stun_addr, sizeof(stun_addr)) < 0) {
        perror("sendto STUN");
        return false;
    }

    // `sock` may be non-blocking (open_udp() defaults to that), so wait for
    // the response with poll() instead of assuming a blocking recvfrom —
    // this also gives the STUN query a real timeout instead of hanging
    // forever if the server never answers.
    pollfd pfd{}; pfd.fd = (decltype(pfd.fd))sock; pfd.events = POLLIN;
    if (poll(&pfd, 1, 3000) <= 0 || !(pfd.revents & POLLIN)) {
        fprintf(stderr, "STUN request timed out\n");
        return false;
    }

    uint8_t resp[512];
    struct sockaddr_in from{};
    socklen_t from_len = sizeof(from);
    ssize_t n = recvfrom(sock, (char*)resp, sizeof(resp), 0, (sockaddr*)&from, &from_len);
    if (n <= 0) {
        perror("recvfrom STUN");
        return false;
    }
    if (n < 20 || from.sin_addr.s_addr != stun_addr.sin_addr.s_addr ||
        from.sin_port != stun_addr.sin_port || memcmp(resp+4, req+4, 16) != 0) {
        fprintf(stderr, "STUN: ignored a reply that doesn't match our request\n");
        return false;
    }

    return p2p_parse_stun_response(resp, n, ip_out, port_out);
}

// Detect whether THIS host's NAT allocates external UDP ports in a
// predictable sequence. Many "symmetric" NATs (common on carrier/mobile
// and some CGNATs) hand out a *different* external port per destination
// instead of reusing the one the local socket is bound to — which is
// exactly why plain ±8 port-prediction (and matching the token's bound
// local port at all) can fail completely, as seen when one side's local
// bind of 51001 came back from STUN as external port 15502 with no
// relation to 51001.
//
// We can't ask the NAT directly, but we CAN measure it: open two more
// throwaway sockets on two adjacent local ports and ask the STUN server
// what external port each gets. If the NAT's allocator is sequential
// (most are, even when the base offset is unpredictable), the external
// ports differ by a roughly fixed amount — that amount is what the OTHER
// peer needs to fan its guesses out by, so we ship it to them in our
// token (decentralized mode) or REGISTER packet (server-as-peer mode).
// Returns 0 if undetectable (STUN failed, or the public IP itself changed
// between queries, meaning the measurement isn't trustworthy).
int p2p_detect_nat_delta(uint16_t base_local_port) {
    uint16_t lp1 = (uint16_t)(base_local_port + 111);
    uint16_t lp2 = (uint16_t)(base_local_port + 112);
    int s1 = -1, s2 = -1;
    bool ok = true;
    try { s1 = open_udp(lp1, true); } catch (...) { ok = false; }
    if (ok) { try { s2 = open_udp(lp2, true); } catch (...) { ok = false; } }

    std::string ip1, ip2; uint16_t ext1 = 0, ext2 = 0;
    if (ok) ok = p2p_get_public_address(ip1, ext1, s1) &&
                 p2p_get_public_address(ip2, ext2, s2);

    if (s1 >= 0) CLOSESOCK(s1);
    if (s2 >= 0) CLOSESOCK(s2);

    if (!ok || ip1.empty() || ip1 != ip2) return 0;
    return (int)ext2 - (int)ext1;
}

// ============================================================================
// CLIENT — TUN + VPN IP, relay or P2P comm mode
// ============================================================================
enum class CommMode { RELAY, P2P };
enum class P2PSt    { NONE, PUNCHING, DIRECT, FALLBACK };

// Key-exchange state for one remote party (the server, or another client).
struct Link {
    sec::Key    pub{};
    SessionPtr  cur, prev, next;       // next = we answered, not yet confirmed
    sec::HsInit hs;                    // our own handshake in flight
    uint64_t    t_hs     = 0;          // last handshake / handshake request sent
    int         hs_n     = 0;          // attempts since the last success
    uint64_t    last_stamp = 0;        // newest handshake stamp accepted
    uint64_t    t_unans  = 0;          // first data sent that nothing came back for
    uint64_t    t_keep   = 0;          // when to confirm one-way incoming data
    bool ready() const { return cur && cur->usable(); }
};

struct Peer {
    sockaddr_in addr{};
    uint32_t    vpn_ip = 0;
    Link        link;
    sec::Key    ctl{};               // control-box key shared with this peer
    bool        initiator = false;   // exactly one side of each pair starts handshakes
    bool        online    = true;
    uint64_t    epoch     = 0;       // last server peer list that included it
    uint64_t    ctl_stamp[C_TYPES] = {}; // newest stamp seen per message type
    uint64_t    challenge = 0, old_challenge = 0; // in our latest punches

    sockaddr_in lan_addr{};     // optional same-LAN candidate (hairpin-NAT fallback)
    bool        has_lan  = false;
    P2PSt       st        = P2PSt::NONE;
    uint64_t    t_pstart  = 0;  // when PUNCHING began
    uint64_t    t_punch   = 0;  // last punch sent
    uint64_t    t_p2prx   = 0;  // last data/ka received from peer
    uint64_t    t_ka      = 0;  // last keepalive sent to peer
    int         punch_n   = 0;  // total punch attempts in current episode
    bool        gave_up   = false; // true: no auto-retry, wait for 'f'
    // One-way direct (symmetric / filtering NAT on one side only):
    uint64_t    t_heard   = 0;  // last packet received DIRECTLY from this peer
    sockaddr_in heard_to{};     // our address its packets were sent to
    uint64_t    t_reach   = 0;  // last REACH from peer: it hears us directly
    sockaddr_in reach_addr{};   // address of the peer that our packets reach
    uint64_t    t_rsent   = 0;  // last REACH we sent about this peer
    sockaddr_in adv{};          // address the server last announced
    int         nat_delta = 0;  // peer's reported symmetric-NAT port
                                 // increment (0 = none/unknown) — see
                                 // p2p_detect_nat_delta()

    bool direct() const { return st == P2PSt::DIRECT; }
    // We may send straight to the peer even though the link is not
    // two-way: it told us (via the server) that our packets arrive.
    bool tx_direct(uint64_t now) const {
        return direct() || (t_reach && now - t_reach < 3000);
    }
    void start_punch(uint64_t now) {
        st = P2PSt::PUNCHING; t_pstart = now; t_punch = 0; punch_n = 0; gave_up = false;
    }
};

static bool same_addr(const sockaddr_in& a, const sockaddr_in& b) {
    return a.sin_addr.s_addr == b.sin_addr.s_addr && a.sin_port == b.sin_port;
}

struct Client {
    // Config
    sec::Identity me;
    uint32_t    my_vpn = 0;
    uint16_t    local_port = 0;
    CommMode    comm = CommMode::RELAY;
    bool        has_srv = true;       // false in decentralized mode
    Link        srv_link;             // srv_link.pub = the server's pinned key
    uint32_t    srv_vpn = 0;          // server's own VPN IP (0 = not on the mesh)
    bool        fatal = false;
    sockaddr_in srv{};
    // Server port rotation for networks that block unusual UDP ports: when
    // the server is silent, move to the next port (same socket, same packets).
    // Default list = {--server port, 443}; on the server, redirect UDP 443 to
    // the real port in the kernel (iptables REDIRECT) — replies then leave
    // from 443 and match srv, so nothing else changes. P2P is unaffected.
    std::vector<uint16_t> srv_ports;
    size_t      srv_pi    = 0;  // index of the port in use
    uint64_t    t_port    = 0;  // when the current port was selected
    bool        port_ok   = false; // server has answered on the current port
    int         nat_delta = 0; // our own measured symmetric-NAT port step,
                                // sent in every REGISTER (0 = none/unknown
                                // or RELAY mode, where it's never measured —
                                // see main()'s client setup)

    // FDs
    int tun_fd   = -1;
    int udp_fd   = -1;
    int ep_fd    = -1;
    int timer_fd = -1; // Linux: periodic wake source so epoll_wait() can
                        // block indefinitely (no polling ceiling) and still
                        // run tick_timers() on schedule.
#ifdef _WIN32
    void* wintun_adapter = nullptr;
    void* wintun_session  = nullptr;
#endif

    // Peers by VPN IP (only touched by main loop — no lock needed)
    std::unordered_map<uint32_t, Peer>     peers;
    std::unordered_map<uint32_t, uint32_t> idx_owner; // session index → VPN IP, 0 = server
    uint64_t    epoch = 0;      // counts the server's WELCOMEs

    // Stats
    uint64_t tx = 0, rx = 0;

    // Timers
    uint64_t t_reg     = 0;
    uint64_t t_srv_rx  = 0;     // last AUTHENTICATED packet from the server
    uint64_t t_status  = 0;
    uint64_t t_netchk  = 0;
    uint64_t t_start   = now_ms();

    // Punch timing constants
    static constexpr uint64_t T_REG_KA   =  5000; // REGISTER heartbeat (5s)
    static constexpr uint64_t T_HS       =  2000; // handshake retry interval
    static constexpr uint64_t T_HS_SLOW  =  5000; //   …after a few failures
    static constexpr uint64_t T_SILENT   = 12000; // no answer this long → new handshake
    static constexpr uint64_t T_KEEP     =  4000; // confirm one-way traffic after this
    static constexpr uint64_t T_PUNCH    =  1000; // punch attempt interval
    static constexpr uint64_t T_PMAX     = 10000; // punch timeout → FALLBACK
    static constexpr uint64_t T_KA       =   500; // P2P keepalive interval
    static constexpr uint64_t T_DROP     =  3000; // P2P silence → FALLBACK
    static constexpr uint64_t T_BGRETRY  = 30000; // FALLBACK background retry interval
    static constexpr uint64_t T_SRVDEAD  = 15000; // server silence → DEAD warning
    static constexpr uint64_t T_STATUS   =  2000; // status line interval
    static constexpr uint64_t T_NETCHK   =  5000; // IP change poll interval
    static constexpr uint64_t T_PORT_NEW = 10000; // never answered on this port → next
    static constexpr uint64_t T_PORT_OLD = 60000; // answered before, now silent → next
    static constexpr uint64_t PEER_MISSED = 5;    // peer lists without it → removed

    void next_srv_port(uint64_t now, const char* why) {
        if (srv_ports.size() < 2) return;
        uint16_t old = ntohs(srv.sin_port);
        srv_pi = (srv_pi + 1) % srv_ports.size();
        srv.sin_port = htons(srv_ports[srv_pi]);
        t_port = now; port_ok = false;
        t_reg = 0; t_srv_rx = 0;            // re-register at once on the new port
        printf("[Client] Server silent on UDP %u (%s) -> trying UDP %u\n",
               old, why, srv_ports[srv_pi]);
    }

    // ── TUN setup ─────────────────────────────────────────────────────────────
    void setup_tun(const char* vpn_ip, int prefix, int mtu) {
#ifdef _WIN32
        if (!g_wintun.load())
            throw std::runtime_error(
                "wintun.dll not found (or missing expected exports). "
                "Download it from https://www.wintun.net/ and place "
                "wintun.dll next to ReVPN-engine.exe, then run as "
                "Administrator.");

        GUID guid{};
        CoCreateGuid(&guid);
        wintun_adapter = g_wintun.CreateAdapter(L"ReVPN0", L"ReVPN", &guid);
        if (!wintun_adapter)
            throw std::runtime_error(
                "WintunCreateAdapter failed (GetLastError=" +
                std::to_string(GetLastError()) + ") — need Administrator?");

        // 4 MiB ring — must be a power of two between 128 KiB and 64 MiB
        // per the Wintun API reference (git.zx2c4.com/wintun/about/#reference).
        wintun_session = g_wintun.StartSession(wintun_adapter, 0x400000);
        if (!wintun_session) {
            g_wintun.CloseAdapter(wintun_adapter); wintun_adapter = nullptr;
            throw std::runtime_error(
                "WintunStartSession failed (GetLastError=" +
                std::to_string(GetLastError()) + ")");
        }

        // Wintun creates the adapter; a normal `netsh` call assigns the
        // IP/MTU, same as how WireGuard-for-Windows does it under the hood
        // (mirrors ReVPN-py's tun.py WindowsTun._configure_ip()).
        uint32_t mask = prefix ? htonl(~((1u<<(32-prefix))-1)) : 0;
        in_addr m{}; m.s_addr = mask;
        char maskbuf[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &m, maskbuf, sizeof(maskbuf));
        std::string ipcmd = std::string("netsh interface ip set address ") +
            "name=\"ReVPN0\" static " + vpn_ip + " " + maskbuf;
        system(ipcmd.c_str());
        std::string mtucmd = "netsh interface ipv4 set subinterface "
            "\"ReVPN0\" mtu=" + std::to_string(mtu) + " store=persistent";
        system(mtucmd.c_str());

        printf("[TUN] ReVPN0 (Wintun)  ip=%s/%d  mtu=%d\n", vpn_ip, prefix, mtu);
#elif !defined(__linux__)
        (void)vpn_ip; (void)prefix; (void)mtu;
        throw std::runtime_error(
            "client mode needs a TUN device, which this build does not "
            "support on this OS. Use ReVPN-py's client, or run this "
            "engine's client mode under WSL2/Linux instead.");
#else
        std::string ifname;
        tun_fd = open_linux_tun(vpn_ip, prefix, mtu, "tun0", ifname);
#endif
    }

    // ── epoll setup ───────────────────────────────────────────────────────────
    void setup_epoll() {
#ifdef __linux__
        ep_fd = epoll_create1(EPOLL_CLOEXEC);
        epoll_event ev{};
        ev.events   = EPOLLIN | EPOLLET; // edge-triggered
        ev.data.fd  = tun_fd;
        epoll_ctl(ep_fd, EPOLL_CTL_ADD, tun_fd, &ev);
        ev.data.fd  = udp_fd;
        epoll_ctl(ep_fd, EPOLL_CTL_ADD, udp_fd, &ev);

        // Periodic timer so epoll_wait() below can block with timeout=-1
        // (true event-driven wakeup, no polling ceiling on packet
        // latency) while tick_timers() (REGISTER/keepalive/etc, all on
        // >=500ms schedules) still runs on time. Level-triggered — must
        // be read() to clear after each fire, see the event loop.
        timer_fd = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC);
        itimerspec its{};
        its.it_value.tv_nsec    = 100'000'000; // first fire in 100ms
        its.it_interval.tv_nsec = 100'000'000; // then every 100ms
        timerfd_settime(timer_fd, 0, &its, nullptr);
        ev.events  = EPOLLIN;
        ev.data.fd = timer_fd;
        epoll_ctl(ep_fd, EPOLL_CTL_ADD, timer_fd, &ev);
#endif
        // Non-Linux: unreachable — setup_tun() above already throws before
        // this would be called (see main()'s client path).
    }

    // ── Keys and sessions ─────────────────────────────────────────────────────
    uint32_t new_idx() {
        uint32_t i;
        do i = randombytes_random(); while (!i || idx_owner.count(i));
        return i;
    }
    void forget(SessionPtr& s) {
        if (s) { idx_owner.erase(s->local_idx); s.reset(); }
    }
    void drop_link(Link& l) {
        forget(l.cur); forget(l.prev); forget(l.next);
        if (l.hs.live) { idx_owner.erase(l.hs.local_idx); l.hs.wipe(); }
    }
    void expire_link(Link& l) {
        for (SessionPtr* s : {&l.cur, &l.prev, &l.next})
            if (*s && (*s)->age() >= sec::REJECT_MS) forget(*s);
    }
    void promote(Link& l, SessionPtr s) {
        forget(l.prev); l.prev = l.cur; l.cur = std::move(s);
        l.hs_n = 0; l.t_unans = 0;
    }

    // Sends a complete frame to a peer: straight if there's a path, otherwise
    // wrapped for the server to relay.
    bool send_peer(Peer& p, const uint8_t* frame, size_t n) {
        uint64_t now = now_ms();
        if (comm == CommMode::P2P && p.tx_direct(now)) {
            usend(udp_fd, frame, n, p.direct() ? p.addr : p.reach_addr);
            return true;
        }
        return send_relay(p, frame, n);
    }
    bool send_relay(Peer& p, const uint8_t* frame, size_t n) {
        if (!has_srv || !srv_link.ready()) return false;
        uint8_t b[512];
        if (RELAY_ROOM + n + sec::TAG > sizeof(b)) return false;
        b[sec::DATA_HDR] = IN_RELAY;
        memcpy(b+sec::DATA_HDR+1, &p.vpn_ip, 4);
        memcpy(b+RELAY_ROOM, frame, n);
        size_t len = srv_link.cur->seal(b, 5+n);
        if (!len) return false;
        usend(udp_fd, b, len, srv);
        return true;
    }
    void send_ctl(Peer& p, uint8_t type, const void* body, size_t n, const sockaddr_in& to) {
        uint8_t b[sec::CTL_MAX];
        size_t len = sec::ctl_seal(p.ctl, my_vpn, type, sec::fresh_stamp(), body, n, b);
        if (len) usend(udp_fd, b, len, to);
    }
    void send_keep(Peer& p) {
        if (!p.link.ready()) return;
        uint8_t b[sec::DATA_HDR+1+sec::TAG];
        b[sec::DATA_HDR] = IN_KEEP;
        size_t len = p.link.cur->seal(b, 1);
        if (len) send_peer(p, b, len);
        p.link.t_keep = 0;
    }

    // who = 0: the server; otherwise a peer's VPN IP
    void start_hs(Link& l, uint32_t who) {
        if (l.hs.live) idx_owner.erase(l.hs.local_idx);
        uint8_t b[sec::INIT_LEN];
        l.t_hs = now_ms(); l.hs_n++;
        if (!sec::make_init(me, l.pub, new_idx(), l.hs, b)) { l.hs.wipe(); return; }
        idx_owner[l.hs.local_idx] = who;
        if (!who) usend(udp_fd, b, sizeof(b), srv);
        else      send_peer(peers[who], b, sizeof(b));
    }

    void on_init(const uint8_t* buf, size_t len, const sockaddr_in& from, uint32_t relayed_by) {
        if (!sec::mac1_ok(me.pub, buf, len)) return;
        sec::HsResp hs;
        if (!sec::read_init(me, buf, len, hs)) return;
        Peer* p = nullptr;
        for (auto& [ip, q] : peers) if (q.link.pub == hs.rs) { p = &q; break; }
        if (!p || p->initiator || (relayed_by && relayed_by != p->vpn_ip)) return;
        if (hs.stamp <= p->link.last_stamp) return;
        p->link.last_stamp = hs.stamp;
        auto ses = std::make_shared<sec::Session>();
        uint8_t out[sec::RESP_LEN];
        if (!sec::make_resp(hs, new_idx(), out, *ses)) return;
        forget(p->link.next);
        p->link.next = ses;
        idx_owner[ses->local_idx] = p->vpn_ip;
        if (relayed_by) send_relay(*p, out, sizeof(out));
        else            usend(udp_fd, out, sizeof(out), from);
    }

    void on_resp(const uint8_t* buf, size_t len, uint32_t relayed_by) {
        if (len != sec::RESP_LEN) return;
        auto it = idx_owner.find(sec::get32(buf+1));
        if (it == idx_owner.end()) return;
        uint32_t who = it->second;
        if (relayed_by && relayed_by != who) return;
        Link* l = &srv_link;
        if (who) {
            auto pit = peers.find(who);
            if (pit == peers.end()) return;
            l = &pit->second.link;
        }
        auto ses = std::make_shared<sec::Session>();
        if (!sec::read_resp(me, l->hs, buf, len, *ses)) return;
        l->hs.wipe();              // its index now belongs to the session
        bool first = !l->ready();
        promote(*l, ses);
        if (who) {
            Peer& p = peers[who];
            if (first) printf("[Key] Secure link with vpn=%s ready\n", ip4str(who).c_str());
            send_keep(p);          // proves to the peer that we hold the keys
        } else {
            if (!t_srv_rx) printf("[Key] Server identity verified, secure link ready\n");
            server_alive();
            do_register();
        }
    }

    void server_alive() {
        t_srv_rx = now_ms();
        if (!port_ok) {
            port_ok = true;
            if (srv_ports.size() > 1)
                printf("[Client] Server reachable on UDP %u\n", ntohs(srv.sin_port));
        }
    }

    // ── VPN packet send ───────────────────────────────────────────────────────
    // `buf` has PKT_ROOM bytes of room before the packet and 2*TAG after it.
    void send_vpn(uint8_t* buf, size_t len) {
        const uint8_t* pkt = buf + PKT_ROOM;
        if (len < 20 || len > MAX_TUN_PKT || (pkt[0] >> 4) != 4) return;
        uint32_t dst; memcpy(&dst, pkt+16, 4);
        if (!inner_ok(pkt, len, my_vpn, dst)) return; // receivers would drop it
        uint8_t* frame = buf + RELAY_ROOM;
        frame[sec::DATA_HDR] = IN_DATA;

        if (has_srv && srv_vpn && dst == srv_vpn) {
            if (!srv_link.ready()) return;
            size_t n = srv_link.cur->seal(frame, 1+len);
            if (n) { usend(udp_fd, frame, n, srv); tx += len; }
            return;
        }
        auto it = peers.find(dst);
        if (it == peers.end()) return;
        Peer& p = it->second;
        if (!p.link.ready()) return;  // tick_links() is already setting one up
        uint64_t now = now_ms();
        bool straight = comm == CommMode::P2P && p.tx_direct(now);
        if (!straight && !(has_srv && srv_link.ready())) return;
        size_t n = p.link.cur->seal(frame, 1+len);
        if (!n) return;
        if (straight) {
            usend(udp_fd, frame, n, p.direct() ? p.addr : p.reach_addr);
        } else {
            buf[sec::DATA_HDR] = IN_RELAY;
            memcpy(buf+sec::DATA_HDR+1, &p.vpn_ip, 4);
            n = srv_link.cur->seal(buf, 5+n);
            if (!n) return;
            usend(udp_fd, buf, n, srv);
        }
        if (!p.link.t_unans) p.link.t_unans = now;
        p.link.t_keep = 0;
        tx += len;
    }

    // Hands a decrypted IP packet to whichever TUN backend this OS has.
    void tun_write(const uint8_t* pkt, size_t n) {
#ifdef __linux__
        write(tun_fd, pkt, n);
#elif defined(_WIN32)
        uint8_t* p = g_wintun.AllocateSendPacket(wintun_session, (DWORD)n);
        if (!p) return; // ring full — drop, same as a blocked write() would
        memcpy(p, pkt, n);
        g_wintun.SendPacket(wintun_session, p);
#else
        (void)pkt; (void)n; // unreachable — no TUN backend on this build
#endif
    }

    void do_register() {
        t_reg = now_ms();
        if (!srv_link.ready()) return;
        uint8_t b[sec::DATA_HDR+1+sizeof(RegMsg)+sec::TAG];
        RegMsg r{nat_delta};
        b[sec::DATA_HDR] = IN_REGISTER; memcpy(b+sec::DATA_HDR+1, &r, sizeof(r));
        size_t n = srv_link.cur->seal(b, 1+sizeof(r));
        if (n) usend(udp_fd, b, n, srv);
    }

    // ── Packet handlers ───────────────────────────────────────────────────────

    void on_welcome(const WelcomeMsg& w) {
        if (w.vpn_ip != my_vpn) {
            printf("[FATAL] The server has this device registered as %s, but it was "
                   "started with --vpn-ip %s\n",
                   ip4str(w.vpn_ip).c_str(), ip4str(my_vpn).c_str());
            fatal = true; g_quit = true;
            return;
        }
        if (w.server_vpn != srv_vpn && w.server_vpn)
            printf("[Client] Server is on the mesh at %s\n", ip4str(w.server_vpn).c_str());
        srv_vpn = w.server_vpn;
        // Peers missing from several lists in a row were revoked on the server
        epoch++;
        for (auto it = peers.begin(); it != peers.end(); ) {
            if (epoch - it->second.epoch <= PEER_MISSED) { ++it; continue; }
            printf("[Peer] vpn=%s is no longer authorized — removed\n", ip4str(it->first).c_str());
            drop_link(it->second.link);
            it = peers.erase(it);
        }
    }

    bool init_peer(Peer& p, const sec::Key& pub, uint32_t vpn) {
        p.link.pub = pub; p.vpn_ip = vpn;
        p.initiator = me.pub < pub;
        return sec::ctl_key(me, pub, p.ctl);
    }

    void on_peer_ent(const PeerEnt& e) {
        sec::Key pub; memcpy(pub.data(), e.pub, 32);
        if (!e.vpn_ip || e.vpn_ip == my_vpn || e.vpn_ip == srv_vpn || pub == me.pub) return;

        auto it = peers.find(e.vpn_ip);
        if (it != peers.end() && it->second.link.pub != pub) { // address reassigned
            drop_link(it->second.link);
            peers.erase(it); it = peers.end();
        }
        bool is_new = it == peers.end();
        Peer& p = peers[e.vpn_ip];
        if (is_new && !init_peer(p, pub, e.vpn_ip)) { peers.erase(e.vpn_ip); return; }
        bool was_online = !is_new && p.online;
        p.epoch = epoch; p.online = e.online;
        // An offline flag only means the server lost it: a working direct
        // link stays up, and there's no address to learn from this entry.
        if (!p.online) return;

        sockaddr_in adv{};
        adv.sin_family   = AF_INET;
        adv.sin_port     = e.port; // already BE
        memcpy(&adv.sin_addr, e.ip, 4);
        bool came    = !was_online;
        bool changed = came || !same_addr(adv, p.adv);
        p.adv = adv;
        // The server announces the address IT sees. Behind a symmetric /
        // multi-IP NAT the peer's mapping toward US differs, and the one
        // its packets actually arrive from is the one that works. Keep that
        // learned address while the link is alive; take the server's only
        // for a new peer or when the announcement itself changed.
        uint64_t now = now_ms();
        bool live = p.direct() || (p.t_heard && now - p.t_heard < 5000);
        if (changed && !live) p.addr = adv;
        p.nat_delta = e.nat_delta; // see tick_p2p()'s wide-prediction probes
        if (!changed) return;

        printf("[Peer] vpn=%-16s  pub=%s%s\n", ip4str(e.vpn_ip).c_str(),
               addrstr(adv).c_str(), came ? "" : " (updated)");
        if (came) p.link.hs_n = 0;

        if (comm != CommMode::P2P || p.direct()) return;
        // Punch a peer that just appeared; restart after an address change
        // unless the user has to ask for it ('f', gave_up).
        if (came || (p.st == P2PSt::FALLBACK && !p.gave_up)) {
            p.start_punch(now);
            printf("[P2P] Punching → vpn=%s  pub=%s\n",
                   ip4str(p.vpn_ip).c_str(), addrstr(p.addr).c_str());
        }
    }

    // A packet arrived straight from peer `p` (not via the server), and it
    // has already been authenticated.
    void heard_direct(Peer& p, const sockaddr_in& from, const AddrBody* to) {
        if (!p.t_heard || now_ms() - p.t_heard > 5000)
            printf("[P2P] Hearing vpn=%s directly from %s\n",
                   ip4str(p.vpn_ip).c_str(), addrstr(from).c_str());
        p.t_heard = now_ms();
        if (to) {
            p.heard_to.sin_family = AF_INET;
            memcpy(&p.heard_to.sin_addr.s_addr, to->ip, 4);
            p.heard_to.sin_port = to->port;
        }
        // Symmetric NAT / multi-IP NAT: the real mapping is where it came
        // from, even if the IP differs from what the server told us.
        if (!p.direct() && !same_addr(p.addr, from)) p.addr = from;
    }

    void on_reach(Peer& p, const AddrBody& a) {
        uint64_t now = now_ms();
        bool was = p.t_reach && now - p.t_reach < 3000;
        p.t_reach = now;
        p.reach_addr.sin_family = AF_INET;
        memcpy(&p.reach_addr.sin_addr.s_addr, a.ip, 4);
        p.reach_addr.sin_port = a.port;
        if (!p.reach_addr.sin_addr.s_addr) p.reach_addr = p.addr;
        if (!was && !p.direct())
            printf("[P2P] One-way direct → vpn=%s via %s (peer hears us;"
                   " its replies come via relay)\n",
                   ip4str(p.vpn_ip).c_str(), addrstr(p.reach_addr).c_str());
    }

    // The peer echoed the random challenge from one of our recent punches, so
    // this address really leads to it: the direct link is up.
    void on_punch_ack(Peer& p, const sockaddr_in& from) {
        bool was_direct = p.direct();
        bool new_is_lan = p2p_is_private_ipv4(from.sin_addr.s_addr);
        if (!was_direct) {
            // First lock-in (or re-establishing after a real drop): both the
            // public and private candidates get punched every tick, so
            // whichever ACK wins this race becomes the address — and it tends
            // to be the private one, since it's physically closer.
            p.addr = from;
        } else if (new_is_lan && !p2p_is_private_ipv4(p.addr.sin_addr.s_addr)) {
            // Already DIRECT: don't let a duplicate ACK from a *different*
            // source reroute us — re-locking forces the far NAT to re-map
            // mid-stream, which drops packets. The one exception is this
            // genuine one-time upgrade from a public to a private address.
            p.addr = from;
        }
        p.st      = P2PSt::DIRECT;
        p.t_p2prx = now_ms();
        p.gave_up = false;
        if (!was_direct)
            printf("[P2P] OK DIRECT  vpn=%-16s  %s%s  (punch#%d)\n",
                   ip4str(p.vpn_ip).c_str(), addrstr(p.addr).c_str(),
                   new_is_lan ? " (LAN)" : "", p.punch_n);
    }

    void on_ctl(const uint8_t* buf, size_t len, const sockaddr_in& from, uint32_t relayed_by) {
        if (len < sec::CTL_HDR) return;
        uint32_t src; memcpy(&src, buf+1, 4);
        if (relayed_by && relayed_by != src) return;
        auto it = peers.find(src);
        if (it == peers.end()) return;
        Peer& p = it->second;
        uint8_t type, body[64]; uint64_t stamp; size_t n;
        if (!sec::ctl_open(p.ctl, buf, len, type, stamp, body, n)) return;
        if (!type || type >= C_TYPES || stamp <= p.ctl_stamp[type]) {
            // One punch burst probes many ports at once and may be reordered
            // on the way, so a punch only has to be recent, not the newest.
            if (type != C_PUNCH || stamp + 500000 < p.ctl_stamp[type]) return;
        } else {
            p.ctl_stamp[type] = stamp;
        }
        bool direct = !relayed_by;
        if (direct && comm != CommMode::P2P) return; // --relay-only means exactly that

        switch (type) {
        case C_PUNCH:
            if (direct && n == sizeof(PunchBody)) {
                PunchBody b; memcpy(&b, body, sizeof(b));
                // Answer to the address it really came from, not the one the
                // server told us: that's what makes symmetric NAT work.
                send_ctl(p, C_PUNCH_ACK, &b.challenge, 8, from);
                heard_direct(p, from, &b.to);
            }
            break;
        case C_PUNCH_ACK:
            if (direct && n == 8) {
                uint64_t c; memcpy(&c, body, 8);
                if (!c || (c != p.challenge && c != p.old_challenge)) return;
                heard_direct(p, from, nullptr);
                on_punch_ack(p, from);
            }
            break;
        case C_KA:
            if (direct) {
                heard_direct(p, from, nullptr);
                if (same_addr(p.addr, from)) p.t_p2prx = now_ms();
            }
            break;
        case C_REACH:
            if (!direct && comm == CommMode::P2P && n == sizeof(AddrBody)) {
                AddrBody a; memcpy(&a, body, sizeof(a)); on_reach(p, a);
            }
            break;
        case C_HSREQ:
            if (p.initiator && now_ms() - p.link.t_hs >= 1000) start_hs(p.link, p.vpn_ip);
            break;
        }
    }

    void on_session(uint8_t* buf, size_t len, const sockaddr_in& from, uint32_t relayed_by) {
        if (len < sec::DATA_HDR + 1 + sec::TAG) return;
        uint32_t idx = sec::get32(buf+1);
        auto it = idx_owner.find(idx);
        if (it == idx_owner.end()) return;
        uint32_t who = it->second;
        if (relayed_by && relayed_by != who) return; // also: no server frames inside a relay
        Peer* p = nullptr; Link* l = &srv_link;
        if (who) {
            auto pit = peers.find(who);
            if (pit == peers.end()) return;
            p = &pit->second; l = &p->link;
        }
        SessionPtr s;
        for (const SessionPtr& c : {l->cur, l->next, l->prev})
            if (c && c->local_idx == idx) { s = c; break; }
        size_t n = 0; bool newest;
        if (!s || !s->open(buf, len, n, newest) || !n) return;

        if (s == l->next) { // the initiator proved it holds the new keys
            bool first = !l->ready();
            l->next = nullptr;
            promote(*l, s);
            if (who && first) printf("[Key] Secure link with vpn=%s ready\n", ip4str(who).c_str());
        }
        l->t_unans = 0;
        uint8_t* pt = buf + sec::DATA_HDR;

        if (p) {
            if (!relayed_by && comm == CommMode::P2P && same_addr(p->addr, from))
                p->t_p2prx = now_ms();
            if (pt[0] == IN_DATA && inner_ok(pt+1, n-1, p->vpn_ip, my_vpn)) {
                tun_write(pt+1, n-1); rx += n-1;
                if (!l->t_keep) l->t_keep = now_ms() + T_KEEP;
            }
            return;
        }

        server_alive();
        switch ((Inner)pt[0]) {
        case IN_WELCOME:
            if (n >= 1+sizeof(WelcomeMsg)) {
                WelcomeMsg w; memcpy(&w, pt+1, sizeof(w)); on_welcome(w);
            }
            break;
        case IN_PEERS:
            for (size_t o = 1; o + sizeof(PeerEnt) <= n; o += sizeof(PeerEnt)) {
                PeerEnt e; memcpy(&e, pt+o, sizeof(e)); on_peer_ent(e);
            }
            break;
        case IN_RELAY:
            if (n > 5) {
                uint32_t src; memcpy(&src, pt+1, 4);
                if (src) on_frame(pt+5, n-5, from, src);
            }
            break;
        case IN_DATA:
            if (srv_vpn && inner_ok(pt+1, n-1, srv_vpn, my_vpn)) {
                tun_write(pt+1, n-1); rx += n-1;
            }
            break;
        default: break;
        }
    }

    // relayed_by: 0 = straight off the wire, else the client the server says
    // it came from. Nothing takes effect before it is authenticated.
    void on_frame(uint8_t* buf, size_t len, const sockaddr_in& from, uint32_t relayed_by) {
        switch (buf[0]) {
        case sec::F_DATA: on_session(buf, len, from, relayed_by); break;
        case sec::F_CTL:  on_ctl(buf, len, from, relayed_by);     break;
        case sec::F_INIT: on_init(buf, len, from, relayed_by);    break;
        case sec::F_RESP: on_resp(buf, len, relayed_by);          break;
        default: break; // includes every protocol v1 packet type
        }
    }
    void on_udp(uint8_t* buf, size_t len, const sockaddr_in& from) {
        if (len) on_frame(buf, len, from, 0);
    }

    // ── Keep every link keyed ─────────────────────────────────────────────────
    void tick_links() {
        uint64_t now = now_ms();
        auto due = [now](const Link& l) {
            return now - l.t_hs >= (l.hs_n < 5 ? T_HS : T_HS_SLOW);
        };
        if (has_srv) {
            expire_link(srv_link);
            bool want = !srv_link.ready() || !t_srv_rx || now - t_srv_rx > T_SILENT ||
                        srv_link.cur->age() > sec::REKEY_MS;
            if (want && due(srv_link)) start_hs(srv_link, 0);
        }
        for (auto& [ip, p] : peers) {
            Link& l = p.link;
            expire_link(l);
            if (l.t_keep && now >= l.t_keep) send_keep(p);
            bool relay = has_srv && srv_link.ready() && p.online;
            if (!relay && !(comm == CommMode::P2P && p.tx_direct(now))) continue;
            // The responder waits a little longer, and only asks.
            uint64_t slack = p.initiator ? 0 : 15000;
            bool want = !l.ready() || l.cur->age() > sec::REKEY_MS + slack ||
                        (l.t_unans && now - l.t_unans > T_SILENT);
            if (!want || !due(l)) continue;
            if (p.initiator) start_hs(l, ip);
            else {
                l.t_hs = now; l.hs_n++;
                uint8_t b[sec::CTL_MAX];
                size_t n = sec::ctl_seal(p.ctl, my_vpn, C_HSREQ, sec::fresh_stamp(), nullptr, 0, b);
                if (n) send_peer(p, b, n);
            }
        }
    }

    // ── P2P state machine tick ────────────────────────────────────────────────
    void tick_p2p() {
        if (comm != CommMode::P2P) return;
        uint64_t now = now_ms();

        for (auto& [ip, p] : peers) {

            // ── One-way direct (Relink concept) ───────────────────────────────
            // We hear the peer directly but the link isn't two-way: tell it
            // through the server, so it sends to us directly while our
            // replies keep using the relay.
            if (has_srv && !p.direct() && p.t_heard && now - p.t_heard < 3000 &&
                now - p.t_rsent >= T_PUNCH) {
                AddrBody a;
                memcpy(a.ip, &p.heard_to.sin_addr.s_addr, 4);
                a.port = p.heard_to.sin_port;
                uint8_t b[sec::CTL_MAX];
                size_t n = sec::ctl_seal(p.ctl, my_vpn, C_REACH, sec::fresh_stamp(), &a, sizeof(a), b);
                if (n) send_relay(p, b, n);
                p.t_rsent = now;
            }
            // Sending one-way: keep our NAT mapping and its "heard" fresh.
            if (!p.direct() && p.tx_direct(now) && now - p.t_ka >= T_KA) {
                send_ctl(p, C_KA, nullptr, 0, p.reach_addr);
                p.t_ka = now;
            }

            // ── PUNCHING ──────────────────────────────────────────────────────
            if (p.st == P2PSt::PUNCHING) {
                if (now - p.t_punch >= T_PUNCH) {
                    p.old_challenge = p.challenge;
                    randombytes_buf(&p.challenge, 8);
                    auto punch = [&](sockaddr_in to, int port) {
                        if (port < 1 || port > 65535) return;
                        to.sin_port = htons((uint16_t)port);
                        PunchBody b; b.challenge = p.challenge;
                        memcpy(b.to.ip, &to.sin_addr.s_addr, 4); b.to.port = to.sin_port;
                        send_ctl(p, C_PUNCH, &b, sizeof(b), to);
                    };
                    int base = ntohs(p.addr.sin_port);
                    punch(p.addr, base);

                    // Same-LAN candidate (hairpin-NAT fallback) — exact
                    // port, no prediction needed, it's not NAT'd.
                    if (p.has_lan) punch(p.lan_addr, ntohs(p.lan_addr.sin_port));

                    // Symmetric NAT port prediction: try ±8 from known port.
                    // Sequential NATs allocate ports +1 each connection.
                    for (int d = 1; d <= 8; d++) { punch(p.addr, base+d); punch(p.addr, base-d); }

                    // Wide prediction using the PEER's own measured NAT
                    // increment (see p2p_detect_nat_delta()): when the peer's
                    // symmetric NAT steps its external port by a fixed amount
                    // per new mapping, fan out further guesses at multiples
                    // of that step. Still cheap: 40 tiny UDP packets.
                    if (p.nat_delta > -65536 && p.nat_delta < 65536 && p.nat_delta != 0)
                        for (int k = 1; k <= 20; k++) {
                            punch(p.addr, base + k*p.nat_delta);
                            punch(p.addr, base - k*p.nat_delta);
                        }

                    p.punch_n++;
                    p.t_punch = now;

                    uint64_t elapsed = now - p.t_pstart;
                    if (elapsed >= T_PMAX) {
                        printf("[P2P] WARN Punch timeout vpn=%-16s"
                               " (%d attempts, %llus)%s\n",
                               ip4str(p.vpn_ip).c_str(), p.punch_n,
                               (unsigned long long)(elapsed/1000),
                               has_srv ? " → relay fallback. Press 'f' to retry." : "");
                        p.st      = P2PSt::FALLBACK;
                        p.gave_up = true; // stop auto-retry
                    }
                }
            }

            // ── DIRECT ────────────────────────────────────────────────────────
            else if (p.st == P2PSt::DIRECT) {
                // Send keepalive to maintain NAT mapping
                if (now - p.t_ka >= T_KA) {
                    send_ctl(p, C_KA, nullptr, 0, p.addr);
                    p.t_ka = now;
                }
                // Silence timeout → fallback
                if (now - p.t_p2prx >= T_DROP) {
                    printf("[P2P] vpn=%-16s keepalive timeout%s\n",
                           ip4str(p.vpn_ip).c_str(), has_srv ? " → relay fallback" : "");
                    p.st      = P2PSt::FALLBACK;
                    p.gave_up = false; // allow background retry
                }
            }

            // ── FALLBACK ──────────────────────────────────────────────────────
            else if (p.st == P2PSt::FALLBACK && !p.gave_up && p.online) {
                // Background retry every T_BGRETRY ms
                if (now - p.t_pstart >= T_BGRETRY) {
                    printf("[P2P] Background retry vpn=%s\n", ip4str(p.vpn_ip).c_str());
                    p.start_punch(now);
                }
            }
        }
    }

    void tick_timers() {
        uint64_t now = now_ms();

        tick_links();
        if (srv_link.ready() && now - t_reg >= T_REG_KA) do_register();

        // P2P per-peer state machine
        tick_p2p();

        // Firewall fallback: rotate server port when it stays silent
        if (!t_port) t_port = now;
        if (!port_ok && now - t_port > T_PORT_NEW)
            next_srv_port(now, "no reply");
        else if (port_ok && t_srv_rx && now - t_srv_rx > T_PORT_OLD)
            next_srv_port(now, "went silent");

        // Warn if server never responded
        static uint64_t t_warn = 0;
        if (!t_srv_rx && !t_warn && now - t_start > 6000) {
            t_warn = now;
            printf("[Client] WARN No answer from %s. A ReVPN server stays silent unless it\n"
                   "         knows this device. Check that:\n"
                   "          - the server is running there, and its UDP port is open\n"
                   "          - --server-key is that server's public key\n"
                   "          - this device is in the server's authorized_keys:\n"
                   "              %s %s\n",
                   addrstr(srv).c_str(), sec::b64(me.pub).c_str(), ip4str(my_vpn).c_str());
        }

        // Server dead notification
        if (t_srv_rx && (now-t_srv_rx) > T_SRVDEAD) {
            static uint64_t last_dead_warn = 0;
            if (now - last_dead_warn > 10000) {
                printf("[Client] WARN Server DEAD (%llus silent) — retrying\n",
                       (unsigned long long)((now-t_srv_rx)/1000));
                last_dead_warn = now;
                t_reg = 0; // force immediate re-register attempt
            }
        }

        // IP change detection (Linux only — getifaddrs; unreachable on other
        // OSes anyway since setup_tun() already throws before run() there)
#ifdef __linux__
        if (now - t_netchk >= T_NETCHK) {
            t_netchk = now;
            static uint32_t lip = 0;
            ifaddrs* ifa = nullptr;
            if (!getifaddrs(&ifa)) {
                for (auto* p = ifa; p; p = p->ifa_next) {
                    if (!p->ifa_addr || p->ifa_addr->sa_family != AF_INET) continue;
                    if (!p->ifa_name) continue;
                    if (strncmp(p->ifa_name,"lo",2)==0) continue;
                    if (strncmp(p->ifa_name,"tun",3)==0) continue;
                    uint32_t cur=((sockaddr_in*)p->ifa_addr)->sin_addr.s_addr;
                    if (cur && lip && cur != lip) {
                        printf("[Net] IP changed — re-registering\n");
                        t_reg = 0; t_srv_rx = 0; // force immediate re-register
                        // Old direct paths are gone; punch again right away
                        if (comm == CommMode::P2P)
                            for (auto& [ip, peer] : peers) peer.start_punch(now);
                    }
                    if (cur) lip = cur;
                    break;
                }
                freeifaddrs(ifa);
            }
        }
#endif

        // Status line
        if (now - t_status >= T_STATUS) {
            t_status = now;
            bool sv_ok = t_srv_rx && (now-t_srv_rx) < T_SRVDEAD;
            const char* sv_s = !t_srv_rx ? "WAIT" : sv_ok ? "OK" : "DEAD";
            int dc = 0, punch = 0, fallback = 0, online = 0, keyed = 0;
            for (auto& [ip, p] : peers) {
                if (!p.online && !p.direct()) continue;
                online++;
                if (p.link.ready()) keyed++;
                if (p.direct()) dc++;
                else if (p.st == P2PSt::PUNCHING) punch++;
                else if (p.st == P2PSt::FALLBACK) fallback++;
            }
            printf("[Status] Server:%-5s  Peers:%d"
                   "  Direct:%d  Punching:%d  Relay:%d  Secured:%d/%d\n",
                   sv_s, online, dc, punch, fallback, keyed, online);
        }
    }

    // ── User commands ─────────────────────────────────────────────────────────
    void force_punch_all() {
        if (comm != CommMode::P2P) { printf("[P2P] Off (relay-only)\n"); return; }
        if (peers.empty()) { printf("[P2P] No peers known yet\n"); return; }
        for (auto& [ip, p] : peers) {
            if (p.direct()) continue;
            printf("[P2P] Force punch → vpn=%s\n", ip4str(p.vpn_ip).c_str());
            p.start_punch(now_ms());
        }
        // Re-register so the server sends fresh peer addresses
        do_register();
    }

    void print_stats() {
        uint64_t now = now_ms();
        bool sv_ok = t_srv_rx && (now-t_srv_rx) < T_SRVDEAD;
        printf("\n=== Client Stats ===\n");
        printf("  Server  : %s  (%s)\n", addrstr(srv).c_str(),
               !t_srv_rx?"CONNECTING":sv_ok?"OK":"DEAD");
        printf("  Comm    : %s\n", comm==CommMode::P2P?"P2P":"RELAY");
        printf("  Secure  : %s (ChaCha20-Poly1305, key age %llus)\n",
               srv_link.ready()?"YES":"not connected",
               srv_link.ready()?(unsigned long long)(srv_link.cur->age()/1000):0ull);
        printf("  TX/RX   : %llu / %llu bytes\n",
               (unsigned long long)tx, (unsigned long long)rx);
        for (auto& [ip, p] : peers) {
            const char* st_s =
                p.st==P2PSt::DIRECT  ?"OK DIRECT"          :
                p.st==P2PSt::PUNCHING?"... PUNCHING"        :
                p.st==P2PSt::FALLBACK?
                    (p.gave_up?"WARN RELAY(gave-up,f=retry)"
                              :"WARN RELAY(bg-retry)")        : "—";
            printf("  Peer vpn=%-16s  pub=%-24s  %s  %s  punch#=%d\n",
                   ip4str(p.vpn_ip).c_str(), addrstr(p.addr).c_str(),
                   st_s, p.link.ready() ? "secured" : p.online ? "no key yet" : "offline",
                   p.punch_n);
        }
        printf("\n");
    }

    // ── Main loop ─────────────────────────────────────────────────────────────
    void run() {
#ifdef _WIN32
        printf("Comm mode : %s\n",
               comm==CommMode::P2P
               ? "P2P (direct when possible, relay fallback)"
               : "RELAY (always via server)");
        printf("Keys: s=stats  f=force-punch  q=quit\n\n");
        start_stdin_thread();

        printf("[Client] Connecting to %s\n", addrstr(srv).c_str());

        static uint8_t tbuf[65536];

        // True event-driven wait instead of a fixed poll ceiling: Wintun
        // hands out a real auto-reset event signaled when a packet is
        // queued, and WSAEventSelect gives the UDP socket the same.
        // WaitForMultipleObjects blocks until either fires, or the 100ms
        // timeout elapses (just to keep tick_timers()'s own >=500ms
        // schedules — REGISTER/keepalive/etc — ticking during idle
        // periods). Packet latency is no longer bounded by any fixed
        // interval the way the old poll(5)/poll(50) loop was.
        HANDLE hTunEvt = g_wintun.GetReadWaitEvent(wintun_session);
        WSAEVENT hUdpEvt = WSACreateEvent();
        WSAEventSelect((SOCKET)udp_fd, hUdpEvt, FD_READ);
        HANDLE waitHandles[2] = { hTunEvt, (HANDLE)hUdpEvt };

        while (!g_quit) {
            WaitForMultipleObjects(2, waitHandles, FALSE, 100);

            // Drain both unconditionally on every wake (timeout, TUN
            // event, or UDP event) — WaitForMultipleObjects only reports
            // one signaled handle even when both are ready.
            for (;;) {
                DWORD sz = 0;
                uint8_t* p = g_wintun.ReceivePacket(wintun_session, &sz);
                if (!p) break;
                if (sz <= MAX_TUN_PKT) {
                    memcpy(tbuf+PKT_ROOM, p, sz);
                    send_vpn(tbuf, sz);
                }
                g_wintun.ReleaseReceivePacket(wintun_session, p);
            }

            for (;;) {
                sockaddr_in from{}; int fl = sizeof(from);
                int r = recvfrom(udp_fd, (char*)tbuf, (int)sizeof(tbuf),
                                  0, (sockaddr*)&from, &fl);
                if (r <= 0) break;
                on_udp(tbuf, (size_t)r, from);
            }
            WSAResetEvent(hUdpEvt);

            char c = g_stdin_cmd.exchange(0, std::memory_order_relaxed);
            if (c) {
                switch (c) {
                case 's': case 'S': print_stats(); break;
                case 'f': case 'F': force_punch_all(); break;
                case 'q': case 'Q': printf("[CMD] Quit\n"); g_quit = true; break;
                default: break;
                }
            }

            tick_timers();
        }

        print_stats();
        g_wintun.EndSession(wintun_session);
        g_wintun.CloseAdapter(wintun_adapter);
#elif !defined(__linux__)
        // Unreachable in practice: setup_tun() throws first on this OS
        // (see main()'s client path) before this is ever called. Guarded
        // here too so the method still compiles without needing
        // epoll/recvmmsg there.
        throw std::runtime_error("client run loop requires Linux (epoll) or Windows (Wintun)");
#else
        printf("Comm mode : %s\n",
               comm==CommMode::P2P
               ? "P2P (direct when possible, relay fallback)"
               : "RELAY (always via server)");
        printf("Keys: s=stats  f=force-punch  q=quit\n\n");
        fcntl(STDIN_FILENO, F_SETFL,
              fcntl(STDIN_FILENO, F_GETFL)|O_NONBLOCK);

        printf("[Client] Connecting to %s\n", addrstr(srv).c_str());

        // Add stdin to epoll for non-blocking reads
        epoll_event ev{};
        ev.events  = EPOLLIN;
        ev.data.fd = STDIN_FILENO;
        epoll_ctl(ep_fd, EPOLL_CTL_ADD, STDIN_FILENO, &ev);

        // Pre-alloc batch recv buffers
        static uint8_t    ubuf[BATCH][RX_SLOT];
        static iovec      uiov[BATCH];
        static sockaddr_in uaddr[BATCH];
        static mmsghdr    umsgs[BATCH];
        memset(umsgs, 0, sizeof(umsgs));
        for (int i = 0; i < BATCH; i++) {
            uiov[i].iov_base  = ubuf[i];
            uiov[i].iov_len   = RX_SLOT;
            umsgs[i].msg_hdr.msg_iov     = &uiov[i];
            umsgs[i].msg_hdr.msg_iovlen  = 1;
            umsgs[i].msg_hdr.msg_name    = &uaddr[i];
            umsgs[i].msg_hdr.msg_namelen = sizeof(sockaddr_in);
        }

        static uint8_t tbuf[65536];
        epoll_event events[16];

        while (!g_quit) {
            // Block indefinitely — no polling ceiling at all. timer_fd
            // (added in setup_epoll(), fires every 100ms) guarantees a
            // wakeup for tick_timers() even with zero packet traffic;
            // tun_fd/udp_fd wake immediately the instant real data
            // arrives, so packet latency is no longer bounded by any
            // fixed tick interval.
            int n = epoll_wait(ep_fd, events, 16, -1);
            if (n < 0) { if (errno==EINTR) continue; break; }

            for (int i = 0; i < n; i++) {
                int fd = events[i].data.fd;

                if (fd == timer_fd) {
                    uint64_t fires;
                    (void)!read(timer_fd, &fires, sizeof(fires)); // clear level-triggered fd

                } else if (fd == tun_fd) {
                    // TUN → VPN: drain all pending packets (EPOLLET)
                    while (true) {
                        ssize_t r = read(tun_fd, tbuf+PKT_ROOM,
                                         sizeof(tbuf)-PKT_ROOM-2*sec::TAG);
                        if (r <= 0) break;
                        send_vpn(tbuf, (size_t)r);
                    }

                } else if (fd == udp_fd) {
                    // UDP → dispatch: batch recv
                    while (true) {
                        // Reset namelen before each recvmmsg
                        for (int j = 0; j < BATCH; j++)
                            umsgs[j].msg_hdr.msg_namelen = sizeof(sockaddr_in);

                        int got = recvmmsg(udp_fd, umsgs, BATCH,
                                           MSG_DONTWAIT, nullptr);
                        if (got <= 0) break;
                        for (int j = 0; j < got; j++)
                            on_udp(ubuf[j], umsgs[j].msg_len, uaddr[j]);
                    }

                } else if (fd == STDIN_FILENO) {
                    char line[32]={};
                    if (read(STDIN_FILENO, line, sizeof(line)-1) > 0) {
                        switch (line[0]) {
                        case 's':case 'S': print_stats(); break;
                        case 'f':case 'F': force_punch_all(); break;
                        case 'q':case 'Q':
                            printf("[CMD] Quit\n"); g_quit=true; break;
                        default: break;
                        }
                    }
                }
            }

            tick_timers();
        }

        print_stats();
#endif
    }
};

// =============================================================================
// DECENTRALIZED MODE  (`--mode decentralized`)
// A real VPN peer — TUN device, actual mesh traffic — established with NO
// rendezvous/relay server at all. Reuses Client's TUN setup, wire format
// (send_vpn/on_udp) and P2P punch/keepalive/retry state machine
// (tick_p2p/tick_links) unchanged; the only thing decentralized mode replaces
// is *how the peer's address is learned* — a public STUN server (Google's)
// plus a copy-pasted token, instead of a server sending a peer list.
// Single UDP port carries everything: STUN query, punch, keepalive, and
// the actual VPN data once direct — see the root README's Abstract.
//
// Token payload: "2,id,pub_ip,pub_port,vpn_ip,lan_ip,lan_port,nat_delta,pubkey",
// base64-encoded — the pieces Client::on_peer_ent() would normally learn
// from a server, learned here from the peer directly instead. A token holds
// no secret, only a public key, so reading one doesn't let anybody in. What
// matters is that nobody can SWAP it on the way: it is what tells the two
// peers who to trust. lan_ip/lan_port let two peers behind the SAME
// router (same pub_ip) connect without relying on NAT hairpinning, which
// many consumer routers don't support — without it, both sides punch
// forever (TX climbing, RX stuck at 0) because packets addressed to your
// own public IP from inside the same LAN never make the round trip back
// in. tick_p2p() punches both candidates; whichever answers first wins.
// =============================================================================
// Token codec — a copy-pasteable string a person hands their peer directly.
static const char* P2P_B64_CHARS =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

std::string p2p_base64_encode(const std::string& in) {
    std::string out;
    int val = 0, bits = -6;
    for (unsigned char c : in) {
        val = (val << 8) + c;
        bits += 8;
        while (bits >= 0) {
            out += P2P_B64_CHARS[(val >> bits) & 0x3F];
            bits -= 6;
        }
    }
    if (bits > -6) out += P2P_B64_CHARS[((val << 8) >> (bits + 8)) & 0x3F];
    while (out.size() % 4) out += '=';
    return out;
}

std::string p2p_base64_decode(const std::string& in) {
    std::vector<int> table(256, -1);
    for (int i = 0; i < 64; i++) table[(unsigned char)P2P_B64_CHARS[i]] = i;

    std::string out;
    int val = 0, bits = -8;
    for (unsigned char c : in) {
        if (table[c] == -1) continue; // skip '=', whitespace, stray chars
        val = (val << 6) + table[c];
        bits += 6;
        if (bits >= 0) {
            out += char((val >> bits) & 0xFF);
            bits -= 8;
        }
    }
    return out;
}

struct P2PPeerToken {
    std::string id;
    std::string ip;
    uint16_t    port = 0;
    uint32_t    vpn_ip = 0;    // network byte order
    std::string lan_ip;        // may be empty if the peer couldn't determine one
    uint16_t    lan_port = 0;
    int         nat_delta = 0; // sender's measured symmetric-NAT port step,
                                // see p2p_detect_nat_delta() (0 = unknown)
    sec::Key    pub{};
};

std::string p2p_make_token(const P2PPeerToken& t) {
    return p2p_base64_encode("2," + t.id + "," + t.ip + "," + std::to_string(t.port) + "," +
        ip4str(t.vpn_ip) + "," + t.lan_ip + "," + std::to_string(t.lan_port) + "," +
        std::to_string(t.nat_delta) + "," + sec::b64(t.pub));
}

// Returns nullptr on success, otherwise what's wrong with the token.
const char* p2p_parse_token(const std::string& token, P2PPeerToken& out) {
    std::string payload = p2p_base64_decode(token);
    std::vector<std::string> f;
    size_t start = 0;
    for (size_t i = 0; i <= payload.size(); i++) {
        if (i == payload.size() || payload[i] == ',') {
            f.push_back(payload.substr(start, i - start));
            start = i + 1;
        }
    }
    if (f.size() == 5 || f.size() == 7 || f.size() == 8)
        return "it comes from ReVPN 1.x, which is not secure and not compatible — "
               "update that peer to 2.x";
    if (f.size() != 9 || f[0] != "2") return "check it was copied in full";
    in_addr a{};
    try {
        out.id        = f[1];
        out.ip        = f[2];
        int port      = std::stoi(f[3]), lport = std::stoi(f[6]);
        if (port < 1 || port > 65535 || lport < 0 || lport > 65535) return "bad port";
        out.port      = (uint16_t)port;
        if (inet_pton(AF_INET, f[4].c_str(), &a) != 1 || !a.s_addr) return "bad VPN IP";
        out.vpn_ip    = a.s_addr;
        out.lan_ip    = f[5];
        out.lan_port  = (uint16_t)lport;
        out.nat_delta = std::stoi(f[7]);
    } catch (...) { return "check it was copied in full"; }
    if (inet_pton(AF_INET, out.ip.c_str(), &a) != 1) return "bad address";
    if (!sec::from_b64(f[8], out.pub)) return "its public key is damaged";
    return nullptr;
}

// Entry point for `--mode decentralized`, called from main() below.
// Returns a process exit code.
int run_decentralized(const std::string& self_id, const std::string& vpn_ip_str, int subnet, int mtu,
                       uint16_t local_udp_port, const sec::Identity& me, const std::vector<std::string>& peer_token_args,
                       const std::string& session_file) {
    Client cli;
    cli.my_vpn     = inet_addr(vpn_ip_str.c_str());
    cli.local_port = local_udp_port;
    cli.comm       = CommMode::P2P;
    cli.has_srv    = false;
    cli.me         = me;

    try {
        cli.udp_fd = open_udp(local_udp_port, /*nonblock=*/true);
    } catch (const std::exception& e) {
        fprintf(stderr, "[Decentralized] %s\n", e.what());
        return 1;
    }
    printf("[Decentralized] UDP socket bound to port %u\n", local_udp_port);

    std::string pub_ip; uint16_t pub_port;
    if (!p2p_get_public_address(pub_ip, pub_port, cli.udp_fd)) {
        fprintf(stderr, "[Decentralized] Failed to get public address via STUN\n");
        CLOSESOCK(cli.udp_fd); return 1;
    }
    printf("[Decentralized] Public address (via STUN): %s:%u\n", pub_ip.c_str(), pub_port);

    std::string lan_ip = p2p_get_local_ip();
    if (!lan_ip.empty())
        printf("[Decentralized] LAN address (fallback for same-router peers): %s:%u\n",
               lan_ip.c_str(), local_udp_port);

    // Measure our own NAT's port-allocation behavior so a peer behind a
    // symmetric NAT that remaps our STUN-reported port to something
    // unrelated (e.g. bound 51001 → external 15502) can still fan out
    // wide, step-based punch guesses instead of giving up after a plain
    // ±8 search. See p2p_detect_nat_delta()'s comment for why.
    int nat_delta = p2p_detect_nat_delta(local_udp_port);
    if (nat_delta != 0)
        printf("[Decentralized] NAT allocates ports in steps of %d — sharing that "
               "with peers so they can punch wide if needed\n", nat_delta);

    P2PPeerToken mine;
    mine.id = self_id; mine.ip = pub_ip; mine.port = pub_port; mine.vpn_ip = cli.my_vpn;
    mine.lan_ip = lan_ip; mine.lan_port = local_udp_port; mine.nat_delta = nat_delta;
    mine.pub = me.pub;
    std::string my_token = p2p_make_token(mine);
    printf("\n============================================================\n"
           " Step 1 — send this token to EVERY peer you want to mesh with\n"
           " (it isn't secret, but use a channel where nobody can alter it):\n"
           "============================================================\n\n"
           "  %s\n\n"
           "============================================================\n"
           " Step 2 — paste each peer's token below, one per line.\n"
           " Leave a line blank when you're done adding peers.\n"
           "============================================================\n\n", my_token.c_str());

    // Collect one or more peer tokens: pre-supplied via --peer-token
    // (repeatable, or comma-separated), loaded from a --session file left
    // by a PREVIOUS run of this same node, or pasted interactively one per
    // line until a blank line. Every peer needs everyone else's token —
    // there's no server to introduce them, so mesh size is however many
    // tokens you hand-exchange.
    std::vector<std::string> raw_tokens;
    for (const auto& arg : peer_token_args) {
        size_t start = 0;
        while (start <= arg.size()) {
            size_t comma = arg.find(',', start);
            std::string tok = arg.substr(start, comma == std::string::npos ? std::string::npos : comma - start);
            if (!tok.empty()) raw_tokens.push_back(tok);
            if (comma == std::string::npos) break;
            start = comma + 1;
        }
    }

    // Reconnecting after this process was killed/crashed/restarted: skip
    // re-pasting tokens if we have a --session file from the run that
    // originally exchanged them. Opt-in, off by default.
    bool loaded_from_session = false;
    if (raw_tokens.empty() && !session_file.empty()) {
        std::ifstream in(session_file);
        if (in) {
            std::string line;
            while (std::getline(in, line)) {
                if (!line.empty() && line.back() == '\r') line.pop_back(); // CRLF-saved files
                if (line.empty() || line[0] == '#') continue;
                raw_tokens.push_back(line);
            }
            if (!raw_tokens.empty()) {
                loaded_from_session = true;
                printf("[Decentralized] Reconnecting: loaded %zu peer token(s) from %s "
                       "(skip pasting — delete this file to force a fresh exchange)\n",
                       raw_tokens.size(), session_file.c_str());
            }
        }
    }

    if (raw_tokens.empty()) {
        for (;;) {
            printf("Peer's token (blank to finish): ");
            fflush(stdout);
            std::string line;
            if (!std::getline(std::cin, line) || line.empty()) break;
            raw_tokens.push_back(line);
        }
    }
    if (raw_tokens.empty()) {
        fprintf(stderr, "[Decentralized] No peer tokens given — nothing to connect to.\n");
        CLOSESOCK(cli.udp_fd); return 1;
    }

    // Persist this run's tokens for the NEXT restart, if asked to. They hold no
    // secrets, but whoever can edit this file decides who this node trusts,
    // so only the owner gets access.
    if (!session_file.empty() && !loaded_from_session) {
#ifndef _WIN32
        mode_t old_mask = umask(077);
        std::ofstream out(session_file, std::ios::trunc);
        umask(old_mask);
#else
        std::ofstream out(session_file, std::ios::trunc);
#endif
        if (out) {
            out << "# ReVPN decentralized session for --id " << self_id
                << " — peer tokens, one per line.\n"
                << "# Peers listed here are trusted: don't let anyone else edit this file.\n"
                << "# Delete this file to force a fresh token exchange next run.\n";
            for (const auto& tok : raw_tokens) out << tok << "\n";
            out.close();
#ifndef _WIN32
            chmod(session_file.c_str(), S_IRUSR | S_IWUSR); // 0600
#endif
            printf("[Decentralized] Saved session to %s — restarting this node will "
                   "auto-reconnect without re-pasting tokens, as long as peers are "
                   "still reachable at the addresses in it\n", session_file.c_str());
        } else {
            fprintf(stderr, "[Decentralized] WARN couldn't write session file %s "
                    "(reconnect-on-restart won't work this run)\n", session_file.c_str());
        }
    }

    std::vector<uint32_t> peer_ips;
    for (const auto& tok : raw_tokens) {
        P2PPeerToken peer;
        if (const char* why = p2p_parse_token(tok, peer)) {
            fprintf(stderr, "[Decentralized] Can't use this token — %s: %s\n", why, tok.c_str());
            CLOSESOCK(cli.udp_fd); return 1;
        }
        if (peer.pub == me.pub || peer.vpn_ip == cli.my_vpn) {
            fprintf(stderr, "[Decentralized] Peer \"%s\" has the same key or VPN IP as this "
                    "node — every node needs its own\n", peer.id.c_str());
            CLOSESOCK(cli.udp_fd); return 1;
        }
        printf("Got it — will punch through to %s now.\n", peer.id.c_str());

        // Seed the peer directly — this is the one thing that would normally
        // come from the server's peer list (see Client::on_peer_ent()).
        Peer& p = cli.peers[peer.vpn_ip];
        if (p.vpn_ip || !cli.init_peer(p, peer.pub, peer.vpn_ip)) {
            fprintf(stderr, "[Decentralized] Peer \"%s\": %s\n", peer.id.c_str(),
                    p.vpn_ip ? "VPN IP given twice, or unusable key" : "unusable key");
            CLOSESOCK(cli.udp_fd); return 1;
        }
        p.addr.sin_family = AF_INET;
        p.addr.sin_port = htons(peer.port);
        inet_pton(AF_INET, peer.ip.c_str(), &p.addr.sin_addr);
        if (!peer.lan_ip.empty() && peer.lan_port != 0) {
            p.lan_addr.sin_family = AF_INET;
            p.lan_addr.sin_port   = htons(peer.lan_port);
            if (inet_pton(AF_INET, peer.lan_ip.c_str(), &p.lan_addr.sin_addr) == 1)
                p.has_lan = true;
        }
        p.nat_delta = peer.nat_delta;
        p.start_punch(now_ms());
        peer_ips.push_back(peer.vpn_ip);
    }
    printf("\n[Decentralized] %zu peer(s) configured.\n\n", peer_ips.size());

    try {
        cli.setup_tun(vpn_ip_str.c_str(), subnet, mtu);
    } catch (const std::exception& e) {
        fprintf(stderr, "[Decentralized] TUN setup failed: %s\n", e.what());
        CLOSESOCK(cli.udp_fd); return 1;
    }
#ifdef __linux__
    cli.setup_epoll();
#endif

    printf("[Decentralized] VPN IP  : %s/%d\n", vpn_ip_str.c_str(), subnet);
    printf("[Decentralized] Key     : %s\n\n", sec::b64(me.pub).c_str());

    uint64_t t_status = 0;

    // No relay to lean on here (unlike normal client/server mode), so a
    // peer that gave up after the initial punch timeout should keep
    // auto-retrying rather than wait for a manual force-punch. Called once
    // per loop iteration by both the Linux and Windows loops below.
    auto retry_and_report = [&cli, &t_status, &peer_ips]() {
        for (auto& [ip, peer_it] : cli.peers) {
            if (peer_it.st == P2PSt::FALLBACK && peer_it.gave_up) {
                if (now_ms() - peer_it.t_pstart >= 10000) {
                    printf("[Decentralized] Retrying punch to %s...\n", ip4str(ip).c_str());
                    peer_it.start_punch(now_ms());
                }
            }
        }

        uint64_t now = now_ms();
        if (now - t_status >= 5000) {
            t_status = now;
            std::string line = "[Status] ";
            for (uint32_t ip : peer_ips) {
                auto it = cli.peers.find(ip);
                const char* st = "?";
                if (it != cli.peers.end()) {
                    st = it->second.direct() ? (it->second.link.ready() ? "SECURE" : "DIRECT, no key yet")
                       : it->second.st == P2PSt::PUNCHING ? "PUNCHING" : "RETRYING";
                }
                char buf[64];
                snprintf(buf, sizeof(buf), "%s:%s  ", ip4str(ip).c_str(), st);
                line += buf;
            }
            line += "TX:" + std::to_string(cli.tx) + "  RX:" + std::to_string(cli.rx);
            printf("%s\n", line.c_str());
        }
    };

#ifdef _WIN32
    static uint8_t ubuf[65536], tbuf[65536];

    // Same event-driven wait as Client::run() — real Wintun/socket
    // events instead of a fixed poll ceiling on packet latency.
    HANDLE hTunEvt = g_wintun.GetReadWaitEvent(cli.wintun_session);
    WSAEVENT hUdpEvt = WSACreateEvent();
    WSAEventSelect((SOCKET)cli.udp_fd, hUdpEvt, FD_READ);
    HANDLE waitHandles[2] = { hTunEvt, (HANDLE)hUdpEvt };

    while (!g_quit) {
        WaitForMultipleObjects(2, waitHandles, FALSE, 100);

        // TUN -> VPN: drain everything currently queued in the Wintun ring.
        for (;;) {
            DWORD sz = 0;
            uint8_t* pkt = g_wintun.ReceivePacket(cli.wintun_session, &sz);
            if (!pkt) break;
            if (sz <= MAX_TUN_PKT) {
                memcpy(tbuf + PKT_ROOM, pkt, sz);
                cli.send_vpn(tbuf, sz);
            }
            g_wintun.ReleaseReceivePacket(cli.wintun_session, pkt);
        }

        // UDP -> dispatch
        for (;;) {
            sockaddr_in from{}; int fl = sizeof(from);
            int r = recvfrom(cli.udp_fd, (char*)ubuf, (int)sizeof(ubuf), 0, (sockaddr*)&from, &fl);
            if (r <= 0) break;
            cli.on_udp(ubuf, (size_t)r, from);
        }
        WSAResetEvent(hUdpEvt);

        cli.tick_links();
        cli.tick_p2p();
        retry_and_report();
    }
#elif !defined(__linux__)
    // Unreachable in practice: setup_tun() throws first on this OS (see
    // above) before this would be reached. Guarded here too so this
    // function still compiles without needing epoll/recvmmsg there.
    (void)retry_and_report;
    throw std::runtime_error("decentralized mode requires Linux (epoll) or Windows (Wintun)");
#else
    static uint8_t tbuf[65536];
    static uint8_t ubuf[65536];
    epoll_event events[16];

    while (!g_quit) {
        // Block indefinitely — timer_fd (set up in cli.setup_epoll())
        // fires every 100ms to drive tick_p2p()/retry_and_report() even
        // with no traffic; tun_fd/udp_fd wake immediately on real data,
        // so no fixed polling ceiling sits on packet latency.
        int n = epoll_wait(cli.ep_fd, events, 16, -1);
        if (n < 0) { if (errno == EINTR) continue; break; }

        for (int i = 0; i < n; i++) {
            int fd = events[i].data.fd;
            if (fd == cli.timer_fd) {
                uint64_t fires;
                (void)!read(cli.timer_fd, &fires, sizeof(fires));
            } else if (fd == cli.tun_fd) {
                while (true) {
                    ssize_t r = read(cli.tun_fd, tbuf + PKT_ROOM,
                                     sizeof(tbuf) - PKT_ROOM - 2*sec::TAG);
                    if (r <= 0) break;
                    cli.send_vpn(tbuf, (size_t)r);
                }
            } else if (fd == cli.udp_fd) {
                while (true) {
                    sockaddr_in from{}; socklen_t fl = sizeof(from);
                    ssize_t r = recvfrom(cli.udp_fd, ubuf, sizeof(ubuf), MSG_DONTWAIT, (sockaddr*)&from, &fl);
                    if (r <= 0) break;
                    cli.on_udp(ubuf, (size_t)r, from);
                }
            }
        }

        cli.tick_links();
        cli.tick_p2p();
        retry_and_report();
    }
#endif

    printf("\n[Decentralized] Shutting down. TX:%llu RX:%llu\n",
           (unsigned long long)cli.tx, (unsigned long long)cli.rx);
    CLOSESOCK(cli.udp_fd);
    return 0;
}

// ── CLI ───────────────────────────────────────────────────────────────────────

static void usage(const char* p) {
    printf("ReVPN engine v" REVPN_VERSION "\n\n");
    printf("Usage:\n");
    printf("  # Server (pure bridge — no TUN, no VPN IP):\n");
    printf("  sudo %s --mode server --bind 0.0.0.0:9000 [--workers 4] \\\n"
           "       --key-file server.key --authorized authorized_keys\n\n",p);
    printf("  # Client relay mode:\n");
    printf("  sudo %s --mode client --vpn-ip 10.13.0.2"
           " --server IP:9000 --server-key KEY --comm relay\n\n",p);
    printf("  # Client P2P mode:\n");
    printf("  sudo %s --mode client --vpn-ip 10.13.0.3"
           " --server IP:9000 --server-key KEY --comm p2p\n\n",p);
    printf("  # Decentralized — real VPN peer, no server at all, just tokens\n");
    printf("  # you exchange by hand (chat, voice, ...). Repeat --peer-token\n");
    printf("  # (or comma-separate) for a mesh of 3+ peers — everyone needs\n");
    printf("  # everyone else's token, since there's no server to introduce them:\n");
    printf("  sudo %s --mode decentralized --id alice --vpn-ip 10.13.0.2\n"
           "    [--port 51001] [--peer-token <token> [--peer-token <token> ...]]\n\n",p);
    printf("  # Print this machine's public key (creating the key file if needed):\n");
    printf("  %s --mode pubkey [--key-file FILE]\n\n",p);
    printf("Security:\n");
    printf("  --key-file   file   This node's private key     (default revpn.key;\n");
    printf("                      created on first use, never share it)\n");
    printf("  --authorized file   (server) devices allowed to join, one per line:\n");
    printf("                      <public key> <vpn ip> [name]  (default authorized_keys;\n");
    printf("                      changes apply within seconds, no restart)\n");
    printf("  --server-key key    (client) the server's public key   (required)\n");
    printf("  All traffic is always encrypted and authenticated; there is no off switch.\n\n");
    printf("Options:\n");
    printf("  --bind     ip:port  Server bind addr        (default 0.0.0.0:9000)\n");
    printf("  --workers  n        Server worker threads   (default 4)\n");
    printf("  --vpn-ip   ip       (server) also join the mesh as a peer,\n");
    printf("                      reachable at this VPN IP — Linux or Windows (Wintun)\n");
    printf("  --xdp-iface if     AF_XDP NIC (e.g. eth0)   (requires -DWITH_XDP)\n");
    printf("  --xdp-copy         Force XDP copy-mode\n");
    printf("  --server   ip:port  Server address (client)\n");
    printf("  --comm     relay|p2p Client comm mode       (default relay)\n");
    printf("  --server-ports a,b  Server UDP ports to rotate through when the\n");
    printf("                      server is silent (default: <port>,443; none = off)\n");
    printf("  --port     n        Client UDP port         (default 51820)\n");
    printf("  --subnet   n        VPN prefix length       (default 16)\n");
    printf("  --mtu      n        TUN MTU, up to 9216      (default 1340 - safe\n");
    printf("                      over the internet; use 1500 for same-LAN peers,\n");
    printf("                      or up to 9000 for jumbo frames IF every hop on\n");
    printf("                      the real path — NICs, switches, this VPN's MTU\n");
    printf("                      on BOTH ends — already agrees, or packets drop)\n");
    printf("  --id         name   (decentralized) your display name in the token\n");
    printf("  --vpn-ip     ip     (decentralized) this node's VPN IP, e.g. 10.13.0.2\n");
    printf("  --port       n      (decentralized) local UDP port          (default 51001)\n");
    printf("  --peer-token tok    (decentralized) a peer's token; repeat this flag\n");
    printf("                      (or comma-separate) for multiple peers — skips\n");
    printf("                      the interactive paste prompt\n");
    printf("  --session    file   (decentralized) auto-reconnect on restart: saves\n");
    printf("                      this run's peer tokens here so a crash/restart\n");
    printf("                      doesn't need them re-pasted. Delete the file to\n");
    printf("                      force a fresh token exchange\n");
    printf("  --config     file   Load settings from a flat YAML file (same format\n");
    printf("                      and keys as the ReVPN.sh wrapper's --config, minus\n");
    printf("                      the stress-test-only keys). Any flag also given on\n");
    printf("                      the command line still overrides the file.\n");
}

// ── --config <file> ──────────────────────────────────────────────────────────
// A flat "key: value" YAML loader — no nesting/lists, matches the same
// minimal format and key set ReVPN.sh's own load_yaml_config() parses
// (config/server.yaml, config/client.yaml), minus the stress-test-only
// keys (clients, duration, rate, size, stress_port), since those don't
// apply to this binary directly. Values loaded here become new defaults;
// they're applied BEFORE the real flag loop in main() runs, so any flag
// also given on the command line still wins — same precedence the
// wrapper script documents.
struct EngineConfig {
    std::string mode, vpn_ip, server_ip, comm_s, xdp_ifname, p2p_id;
    uint16_t bind_port, server_port, client_port;
    int subnet, mtu, n_workers;
    bool xdp_force_copy;
    std::string server_ports_s, key_file, auth_file, server_key;
};

static std::string yaml_trim(const std::string& s) {
    size_t a = s.find_first_not_of(" \t");
    if (a == std::string::npos) return "";
    size_t b = s.find_last_not_of(" \t");
    std::string t = s.substr(a, b - a + 1);
    if (t.size() >= 2 && ((t.front()=='"' && t.back()=='"') || (t.front()=='\'' && t.back()=='\'')))
        t = t.substr(1, t.size()-2);
    return t;
}

static void load_yaml_config(const std::string& path, EngineConfig& c) {
    std::ifstream f(path);
    if (!f) { fprintf(stderr, "config file not found: %s\n", path.c_str()); exit(1); }

    std::string line;
    while (std::getline(f, line)) {
        auto hash = line.find('#');
        if (hash != std::string::npos) line = line.substr(0, hash);
        auto colon = line.find(':');
        if (colon == std::string::npos) continue;

        std::string key = yaml_trim(line.substr(0, colon));
        std::string val = yaml_trim(line.substr(colon + 1));
        if (key.empty()) continue;

        if (key == "port") {
            if (val.empty()) continue;
            uint16_t p = (uint16_t)std::stoi(val);
            if (c.mode == "server") c.bind_port = p; else c.client_port = p;
        }
        else if (key == "workers")   { if (!val.empty()) c.n_workers = std::stoi(val); }
        else if (key == "xdp_iface") { c.xdp_ifname = val; }
        else if (key == "xdp_copy")  { c.xdp_force_copy = (val == "true"); }
        else if (key == "connect") {
            auto p = val.rfind(':');
            if (p != std::string::npos) {
                c.server_ip = val.substr(0, p);
                c.server_port = (uint16_t)std::stoi(val.substr(p + 1));
            }
        }
        else if (key == "vpn_ip")     { c.vpn_ip = val; }
        else if (key == "subnet")     { if (!val.empty()) c.subnet = std::stoi(val); }
        else if (key == "key_file")   { if (!val.empty()) c.key_file = val; }
        else if (key == "authorized") { if (!val.empty()) c.auth_file = val; }
        else if (key == "server_key") { c.server_key = val; }
        else if (key == "mtu")        { if (!val.empty()) c.mtu = std::stoi(val); }
        else if (key == "encrypt") {
            if (val == "false") {
                fprintf(stderr, "%s: \"encrypt: false\" is not supported any more — ReVPN 2.x "
                        "always encrypts. Remove that line.\n", path.c_str());
                exit(1);
            }
        }
        else if (key == "server_ports") { c.server_ports_s = val; }
        else if (key == "relay_only") { c.comm_s = (val == "true") ? "relay" : "p2p"; }
        else if (key == "id")         { c.p2p_id = val; }
        // unknown keys (including stress-test-only ones) are ignored
    }
}

int main(int argc, char* argv[]) {
#ifdef _WIN32
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        fprintf(stderr, "WSAStartup failed\n");
        return 1;
    }
#endif
    if (sodium_init() < 0) { fprintf(stderr, "libsodium failed to initialize\n"); return 1; }
    setvbuf(stdout, nullptr, _IOLBF, BUFSIZ); // keep logs current when redirected
    if (argc < 2) { usage(argv[0]); return 1; }

    std::string mode, vpn_ip, server_ip, comm_s="relay", xdp_ifname;
    uint16_t bind_port=9000, server_port=9000, client_port=51820;
    int subnet=16, mtu=DEFAULT_MTU, n_workers=4;
    bool xdp_force_copy=false;
    std::string key_file="revpn.key", auth_file="authorized_keys", server_key;
    std::string p2p_id;
    std::vector<std::string> peer_tokens;
    std::string server_ports_s; // --server-ports 9000,443 (client mode; "none" = no fallback)
    std::string session_file; // --session <file> — decentralized mode only, see run_decentralized()

    // A config file's values become the new defaults before the real flag
    // loop below runs, so any flag also given on the command line still
    // overrides it — same precedence ReVPN.sh documents for its own
    // --config. --mode is pre-scanned too since the config loader needs it
    // to know whether a bare "port:" key means the server's bind port or
    // the client/decentralized local port.
    std::string cfg_path;
    for (int i=1; i<argc; i++) {
        std::string a=argv[i];
        if      (a=="--config" && i+1<argc) cfg_path=argv[i+1];
        else if (a=="--mode"   && i+1<argc) mode=argv[i+1];
    }
    if (!cfg_path.empty()) {
        EngineConfig c{mode, vpn_ip, server_ip, comm_s, xdp_ifname, p2p_id,
                       bind_port, server_port, client_port,
                       subnet, mtu, n_workers, xdp_force_copy, server_ports_s,
                       key_file, auth_file, server_key};
        load_yaml_config(cfg_path, c);
        vpn_ip=c.vpn_ip; server_ip=c.server_ip; comm_s=c.comm_s; xdp_ifname=c.xdp_ifname;
        p2p_id=c.p2p_id;
        bind_port=c.bind_port; server_port=c.server_port; client_port=c.client_port;
        subnet=c.subnet; mtu=c.mtu; n_workers=c.n_workers;
        key_file=c.key_file; auth_file=c.auth_file; server_key=c.server_key;
        xdp_force_copy=c.xdp_force_copy;
        server_ports_s=c.server_ports_s;
    }

    for (int i=1; i<argc; i++) {
        std::string a=argv[i];
        if      (a=="--config"  &&i+1<argc) ++i; // already applied above
        else if (a=="--mode"    &&i+1<argc) mode=argv[++i];
        else if (a=="--vpn-ip"  &&i+1<argc) vpn_ip=argv[++i];
        else if (a=="--bind"    &&i+1<argc) {
            std::string r=argv[++i]; auto c=r.rfind(':');
            bind_port=(c!=std::string::npos)?(uint16_t)std::stoi(r.substr(c+1)):9000;
        }
        else if (a=="--server"  &&i+1<argc) {
            std::string r=argv[++i]; auto c=r.rfind(':');
            if(c==std::string::npos){fprintf(stderr,"--server needs ip:port\n");return 1;}
            server_ip=r.substr(0,c); server_port=(uint16_t)std::stoi(r.substr(c+1));
        }
        else if (a=="--server-ports" &&i+1<argc) server_ports_s=argv[++i];
        else if (a=="--comm"    &&i+1<argc) comm_s=argv[++i];
        else if (a=="--port"    &&i+1<argc) client_port=(uint16_t)atoi(argv[++i]);
        else if (a=="--subnet"  &&i+1<argc) subnet=atoi(argv[++i]);
        else if (a=="--workers"   &&i+1<argc) n_workers=atoi(argv[++i]);
        else if (a=="--xdp-iface" &&i+1<argc) xdp_ifname=argv[++i];
        else if (a=="--xdp-copy")             xdp_force_copy=true;
        else if (a=="--key-file"  &&i+1<argc) key_file=argv[++i];
        else if (a=="--authorized"&&i+1<argc) auth_file=argv[++i];
        else if (a=="--server-key"&&i+1<argc) server_key=argv[++i];
        else if (a=="--node-id"   &&i+1<argc) {
            ++i; fprintf(stderr,"--node-id is ignored: nodes are identified by their key now\n");
        }
        else if (a=="--mtu"     &&i+1<argc) mtu=atoi(argv[++i]);
        else if (a=="--no-encrypt") {
            fprintf(stderr,"--no-encrypt is not supported any more: ReVPN 2.x always encrypts\n");
            return 1;
        }
        else if (a=="--id"          &&i+1<argc) p2p_id=argv[++i];
        else if (a=="--peer-token"  &&i+1<argc) peer_tokens.push_back(argv[++i]);
        else if (a=="--session"     &&i+1<argc) session_file=argv[++i];
        else if (a=="--help"||a=="-h") { usage(argv[0]); return 0; }
        else { fprintf(stderr,"Unknown: %s\n",a.c_str()); return 1; }
    }

    // Fail loudly instead of silently truncating every packet above
    // MAX_TUN_PKT — that failure mode is "traffic mysteriously corrupts
    // above N bytes", much nastier to debug than a flat refusal to start.
    // 576 is the smallest MTU any IPv4 path is required to support.
    if (mtu < 576 || (size_t)mtu > MAX_TUN_PKT) {
        fprintf(stderr, "--mtu %d is out of range — must be 576-%zu "
                "(this build's packet buffers are sized for %zu)\n",
                mtu, MAX_TUN_PKT, MAX_TUN_PKT);
        return 1;
    }

    sec::Identity me;
    try {
        bool created = false;
        if (mode=="server"||mode=="client"||mode=="decentralized"||mode=="pubkey")
            sec::load_or_create_identity(key_file, me, created);
        if (created) fprintf(stderr, "Created a new private key: %s\n", key_file.c_str());
    } catch (const std::exception& e) {
        fprintf(stderr,"[FATAL] %s\n",e.what()); return 1;
    }
    if (mode == "pubkey") { printf("%s\n", sec::b64(me.pub).c_str()); return 0; }

    if (!vpn_ip.empty()) {
        in_addr a{};
        if (inet_pton(AF_INET, vpn_ip.c_str(), &a) != 1 || !a.s_addr) {
            fprintf(stderr, "--vpn-ip %s is not an IPv4 address\n", vpn_ip.c_str()); return 1;
        }
    }
    if (subnet < 1 || subnet > 32) { fprintf(stderr, "--subnet must be 1-32\n"); return 1; }

    if (mode == "decentralized") {
        if (p2p_id.empty())  { fprintf(stderr,"decentralized mode needs --id\n\n"); usage(argv[0]); return 1; }
        if (vpn_ip.empty())  { fprintf(stderr,"decentralized mode needs --vpn-ip\n\n"); usage(argv[0]); return 1; }
        if (p2p_id.find(',') != std::string::npos) { fprintf(stderr,"--id can't contain a comma\n"); return 1; }
        if (client_port == 51820) client_port = 51001; // pick a default distinct from client mode's own default
        signal(SIGINT,onsig); signal(SIGTERM,onsig);
#ifndef _WIN32
        signal(SIGPIPE,SIG_IGN);
#endif
        return run_decentralized(p2p_id, vpn_ip, subnet, mtu, client_port, me, peer_tokens, session_file);
    }

    if (mode!="server"&&mode!="client") {
        fprintf(stderr,"--mode must be server, client, decentralized, or pubkey\n\n");
        usage(argv[0]); return 1;
    }
    if (mode=="client"&&(vpn_ip.empty()||server_ip.empty())) {
        fprintf(stderr,"client needs --vpn-ip and --server\n\n");
        usage(argv[0]); return 1;
    }

    sec::Key srv_pub{};
    if (mode=="client" && !sec::from_b64(server_key, srv_pub)) {
        fprintf(stderr, server_key.empty()
                ? "client needs --server-key <the server's public key>.\n"
                  "Get it on the server with: ReVPN-engine --mode pubkey --key-file <its key file>\n"
                : "--server-key is not a valid public key\n");
        return 1;
    }

    printf("╔══════════════════════════════════════════╗\n");
    printf("║       MeshVPN  (hub-and-spoke)          ║\n");
    printf("║       v" REVPN_VERSION "                             ║\n");
    printf("╚══════════════════════════════════════════╝\n\n");

    signal(SIGINT,onsig); signal(SIGTERM,onsig);
#ifndef _WIN32
    signal(SIGPIPE,SIG_IGN);
#endif

    try {
        if (mode == "server") {
            printf("  Mode    : SERVER (bridge%s)\n",
                   vpn_ip.empty() ? ", no TUN" : " + peer");
            printf("  Bind    : 0.0.0.0:%u\n", bind_port);
            printf("  Workers : %d\n", n_workers);
            if (!vpn_ip.empty())
                printf("  VPN IP  : %s/%d  (server reachable on the mesh)\n",
                       vpn_ip.c_str(), subnet);
            printf("  Key     : %s\n", sec::b64(me.pub).c_str());
            printf("  Devices : %s\n\n", auth_file.c_str());

            Server srv;
            srv.me             = me;
            srv.auth_path      = auth_file;
            srv.bind_port      = bind_port;
            srv.n_workers      = n_workers;
            srv.xdp_ifname     = xdp_ifname;
            srv.xdp_force_copy = xdp_force_copy;
            if (!vpn_ip.empty()) srv.setup_self_tun(vpn_ip.c_str(), subnet, mtu);
            srv.reload_auth();
            if (srv.by_key.empty())
                printf("[Auth] No devices are authorized yet, so nobody can connect. Add lines to\n"
                       "       %s:  <public key> <vpn ip> [name]\n", auth_file.c_str());
            srv.run();

        } else {
            CommMode cm = (comm_s=="p2p") ? CommMode::P2P : CommMode::RELAY;
            printf("  Mode    : CLIENT\n");
            printf("  VPN IP  : %s/%d\n", vpn_ip.c_str(), subnet);
            printf("  Server  : %s:%u\n", server_ip.c_str(), server_port);
            printf("  Comm    : %s\n", cm==CommMode::P2P
                   ?"P2P":"RELAY");
            printf("  Port    : %u\n",   client_port);
            printf("  Key     : %s\n\n", sec::b64(me.pub).c_str());

            Client cli;
            cli.my_vpn     = inet_addr(vpn_ip.c_str());
            cli.me         = me;
            cli.srv_link.pub = srv_pub;
            cli.local_port = client_port;
            cli.comm       = cm;
            cli.srv.sin_family      = AF_INET;
            cli.srv.sin_port        = htons(server_port);
            cli.srv.sin_addr.s_addr = inet_addr(server_ip.c_str());
            cli.srv_ports.push_back(server_port);
            if (server_ports_s.empty()) {
                if (server_port != 443) cli.srv_ports.push_back(443);
            } else if (server_ports_s != "none") {
                cli.srv_ports.clear();
                size_t b = 0;
                while (b <= server_ports_s.size()) {
                    size_t e = server_ports_s.find(',', b);
                    if (e == std::string::npos) e = server_ports_s.size();
                    int pv = atoi(server_ports_s.substr(b, e-b).c_str());
                    if (pv > 0 && pv < 65536) cli.srv_ports.push_back((uint16_t)pv);
                    b = e + 1;
                }
                if (cli.srv_ports.empty()) cli.srv_ports.push_back(server_port);
                cli.srv.sin_port = htons(cli.srv_ports[0]);
            }
            if (cli.srv_ports.size() > 1) {
                printf("  Fallback: server ports");
                for (auto pv : cli.srv_ports) printf(" %u", pv);
                printf(" (rotate when silent)\n");
            }
            if (cli.srv.sin_addr.s_addr == INADDR_NONE)
                throw std::runtime_error("Invalid server IP: " + server_ip);

            cli.udp_fd = open_udp(client_port, true);

            // Same symmetric-NAT measurement decentralized mode does (see
            // p2p_detect_nat_delta()'s comment) — only worth the extra
            // STUN round trips when we'll actually attempt direct P2P
            // punching. RELAY-mode clients never punch, so skip it there.
            if (cm == CommMode::P2P) {
                cli.nat_delta = p2p_detect_nat_delta(client_port);
                if (cli.nat_delta != 0)
                    printf("[P2P] Our NAT allocates ports in steps of %d — "
                           "sharing that via REGISTER so peers can punch wide if needed\n",
                           cli.nat_delta);
            }

            cli.setup_tun(vpn_ip.c_str(), subnet, mtu);
            cli.setup_epoll();
            cli.run();
            if (cli.fatal) return 1;
        }
    } catch (const std::exception& e) {
        fprintf(stderr,"[FATAL] %s\n",e.what()); return 1;
    }

    printf("[MeshVPN] Done\n");
    return 0;
}
