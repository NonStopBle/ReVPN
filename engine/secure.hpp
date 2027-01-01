// ============================================================================
// secure.hpp — ReVPN's cryptographic layer (wire protocol v2)
// ============================================================================
// Created by Rezier Labs
// License: PolyForm Noncommercial 1.0.0 — see LICENSE in the repository root.
//
// Nothing here is a home-made cipher: every primitive comes from libsodium and
// the key exchange is the published Noise pattern
//
//     Noise_IK_25519_ChaChaPoly_SHA256        (https://noiseprotocol.org)
//
// Three kinds of protection are built from it:
//
//   1. Handshake (F_INIT / F_RESP). Mutual authentication by static Curve25519
//      keys, plus fresh ephemeral keys for forward secrecy.
//   2. Session   (F_DATA). ChaCha20-Poly1305 with a 64-bit counter nonce and a
//      sliding replay window. Keys are replaced every REKEY_MS and refused
//      after REJECT_MS.
//   3. Control box (F_CTL). Small peer-to-peer messages (hole punching, which
//      must work before a session exists) sealed with XChaCha20-Poly1305 under
//      a key derived from both peers' static keys.
// ============================================================================
#pragma once

#include <sodium.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <stdexcept>
#include <string>
#ifndef _WIN32
#include <cerrno>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace sec {

using Key = std::array<uint8_t, 32>;

// Hash for unordered_map<Key, …>. Public keys are uniformly distributed.
struct KeyHash {
    size_t operator()(const Key& k) const {
        size_t v; memcpy(&v, k.data(), sizeof(v)); return v;
    }
};

// ── Frame types: the first byte of every UDP datagram ────────────────────────
// Deliberately disjoint from protocol v1 (0x01-0x06, 0x20, 0x21), whose
// unauthenticated packets are not understood any more.
enum Frame : uint8_t {
    F_INIT = 0x41,  // type | noise msg 1 | mac1(16)
    F_RESP = 0x42,  // type | receiver index(4) | noise msg 2
    F_CTL  = 0x43,  // type | sender VPN IP(4) | nonce(24) | sealed box
    F_DATA = 0x44,  // type | receiver index(4) | counter(8) | ciphertext+tag
};

static constexpr size_t TAG      = 16;
static constexpr size_t HS_PAY1  = 12;                          // timestamp(8) + index(4)
static constexpr size_t HS_PAY2  = 4;                           // index(4)
static constexpr size_t NOISE1   = 32 + (32+TAG) + (HS_PAY1+TAG);
static constexpr size_t NOISE2   = 32 + (HS_PAY2+TAG);
static constexpr size_t INIT_LEN = 1 + NOISE1 + 16;
static constexpr size_t RESP_LEN = 1 + 4 + NOISE2;
static constexpr size_t DATA_HDR = 1 + 4 + 8;
static constexpr size_t CTL_HDR  = 1 + 4 + 24;

#ifndef REVPN_REKEY_MS
#define REVPN_REKEY_MS 120000      // only tests change this
#endif
static constexpr uint64_t REKEY_MS  = REVPN_REKEY_MS;       // start replacing a key at this age
static constexpr uint64_t REJECT_MS = REVPN_REKEY_MS*3/2;   // never use a key older than this
static constexpr uint64_t MAX_MSGS  = 1ull << 60;

inline uint64_t mono_ms() {
    using namespace std::chrono;
    return (uint64_t)duration_cast<milliseconds>(
        steady_clock::now().time_since_epoch()).count();
}

// Strictly increasing wall-clock stamp (µs). Receivers only ever compare a
// peer's stamp with that same peer's previous one, so clocks on different
// machines don't have to agree — but one machine's clock must not go back.
inline uint64_t fresh_stamp() {
    static std::atomic<uint64_t> last{0};
    using namespace std::chrono;
    uint64_t t = (uint64_t)duration_cast<microseconds>(
        system_clock::now().time_since_epoch()).count();
    uint64_t prev = last.load();
    uint64_t next;
    do { next = t > prev ? t : prev + 1; }
    while (!last.compare_exchange_weak(prev, next));
    return next;
}

inline void put64(uint8_t* p, uint64_t v) { for (int i=0;i<8;i++) p[i]=(uint8_t)(v>>(8*i)); }
inline uint64_t get64(const uint8_t* p) { uint64_t v=0; for (int i=0;i<8;i++) v|=(uint64_t)p[i]<<(8*i); return v; }
inline void put32(uint8_t* p, uint32_t v) { for (int i=0;i<4;i++) p[i]=(uint8_t)(v>>(8*i)); }
inline uint32_t get32(const uint8_t* p) { uint32_t v=0; for (int i=0;i<4;i++) v|=(uint32_t)p[i]<<(8*i); return v; }

// ── Keys ─────────────────────────────────────────────────────────────────────
struct Identity {
    Key priv{}, pub{};
    ~Identity() { sodium_memzero(priv.data(), priv.size()); }
};

inline std::string b64(const Key& k) {
    char out[sodium_base64_ENCODED_LEN(32, sodium_base64_VARIANT_ORIGINAL)];
    sodium_bin2base64(out, sizeof(out), k.data(), k.size(), sodium_base64_VARIANT_ORIGINAL);
    return out;
}

inline bool from_b64(const std::string& s, Key& out) {
    size_t n = 0; const char* end = nullptr;
    if (sodium_base642bin(out.data(), out.size(), s.c_str(), s.size(), " \t\r\n",
                          &n, &end, sodium_base64_VARIANT_ORIGINAL) != 0) return false;
    return n == 32 && end == s.c_str() + s.size() && !sodium_is_zero(out.data(), 32);
}

// Loads the private key, creating it (mode 0600) the first time. Refuses a key
// file that other users can read, the way ssh does.
inline void load_or_create_identity(const std::string& path, Identity& id, bool& created) {
    created = false;
    std::string text;
#ifndef _WIN32
    int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0 && errno != ENOENT)
        throw std::runtime_error("can't read key file " + path + ": " + strerror(errno));
    if (fd >= 0) {
        struct stat st{};
        if (fstat(fd, &st) == 0 && (st.st_mode & 077)) {
            close(fd);
            throw std::runtime_error("key file " + path + " is accessible by other users — "
                                     "run: chmod 600 " + path);
        }
        char buf[128]; ssize_t n = read(fd, buf, sizeof(buf));
        close(fd);
        if (n > 0) text.assign(buf, (size_t)n);
        sodium_memzero(buf, sizeof(buf));
    }
    bool exists = fd >= 0;
#else
    FILE* f = fopen(path.c_str(), "rb");
    bool exists = f != nullptr;
    if (f) {
        char buf[128]; size_t n = fread(buf, 1, sizeof(buf), f); fclose(f);
        text.assign(buf, n); sodium_memzero(buf, sizeof(buf));
    }
#endif
    if (exists) {
        bool ok = from_b64(text, id.priv);
        if (!text.empty()) sodium_memzero(&text[0], text.size());
        if (!ok) throw std::runtime_error("key file " + path + " is not a valid ReVPN key");
    } else {
        randombytes_buf(id.priv.data(), 32);
        std::string line = b64(id.priv) + "\n";
#ifndef _WIN32
        int w = open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
        if (w < 0) throw std::runtime_error("can't create key file " + path + ": " + strerror(errno));
        bool ok = write(w, line.data(), line.size()) == (ssize_t)line.size() && fsync(w) == 0;
        close(w);
#else
        FILE* w = fopen(path.c_str(), "wb");
        if (!w) throw std::runtime_error("can't create key file " + path);
        bool ok = fwrite(line.data(), 1, line.size(), w) == line.size();
        ok = fclose(w) == 0 && ok;
#endif
        sodium_memzero(&line[0], line.size());
        if (!ok) throw std::runtime_error("can't write key file " + path);
        created = true;
    }
    crypto_scalarmult_base(id.pub.data(), id.priv.data());
}

// ── Noise symmetric state ────────────────────────────────────────────────────
inline void nonce12(uint8_t out[12], uint64_t n) { memset(out, 0, 4); put64(out+4, n); }

struct Sym {
    uint8_t ck[32], h[32], k[32];
    uint64_t n = 0;

    ~Sym() { sodium_memzero(ck, 32); sodium_memzero(k, 32); }

    void init() {
        // Exactly 32 characters == SHA-256's output size, so per the Noise
        // spec the name itself (no padding, no hashing) is the initial hash.
        static const char name[] = "Noise_IK_25519_ChaChaPoly_SHA256";
        static_assert(sizeof(name) == 33, "protocol name must be 32 bytes");
        memcpy(h, name, 32); memcpy(ck, name, 32); memset(k, 0, 32); n = 0;
        static const char prologue[] = "ReVPN wire protocol v2";
        mix_hash((const uint8_t*)prologue, sizeof(prologue)-1);
    }
    void mix_hash(const uint8_t* d, size_t len) {
        crypto_hash_sha256_state s;
        crypto_hash_sha256_init(&s);
        crypto_hash_sha256_update(&s, h, 32);
        crypto_hash_sha256_update(&s, d, len);
        crypto_hash_sha256_final(&s, h);
    }
    static void hkdf2(const uint8_t* ck_in, const uint8_t* ikm, size_t ikm_len,
                      uint8_t o1[32], uint8_t o2[32]) {
        uint8_t prk[32], t[33];
        crypto_auth_hmacsha256_state s;
        crypto_auth_hmacsha256_init(&s, ck_in, 32);
        crypto_auth_hmacsha256_update(&s, ikm, ikm_len);
        crypto_auth_hmacsha256_final(&s, prk);
        uint8_t one = 1;
        crypto_auth_hmacsha256(t, &one, 1, prk);
        t[32] = 2;
        uint8_t second[32];
        crypto_auth_hmacsha256(second, t, 33, prk);
        memcpy(o1, t, 32); memcpy(o2, second, 32);
        sodium_memzero(prk, 32); sodium_memzero(t, 33); sodium_memzero(second, 32);
    }
    // MixKey(DH(priv, pub)). False for low-order points (all-zero output).
    bool mix_dh(const Key& priv, const Key& pub) {
        uint8_t dh[32], nck[32];
        if (crypto_scalarmult(dh, priv.data(), pub.data()) != 0) return false;
        hkdf2(ck, dh, 32, nck, k);
        memcpy(ck, nck, 32); n = 0;
        sodium_memzero(dh, 32); sodium_memzero(nck, 32);
        return true;
    }
    void enc(uint8_t* out, const uint8_t* in, size_t len) { // writes len+TAG
        uint8_t nb[12]; nonce12(nb, n++);
        crypto_aead_chacha20poly1305_ietf_encrypt(out, nullptr, in, len, h, 32, nullptr, nb, k);
        mix_hash(out, len + TAG);
    }
    bool dec(uint8_t* out, const uint8_t* in, size_t clen) { // writes clen-TAG
        uint8_t nb[12]; nonce12(nb, n++);
        if (crypto_aead_chacha20poly1305_ietf_decrypt(out, nullptr, nullptr, in, clen,
                                                      h, 32, nb, k) != 0) return false;
        mix_hash(in, clen);
        return true;
    }
    void split(uint8_t k1[32], uint8_t k2[32]) { hkdf2(ck, nullptr, 0, k1, k2); }
};

// ── Session: transport keys + replay window ──────────────────────────────────
struct Session {
    uint32_t local_idx = 0;  // peers put this in frames addressed to us
    uint32_t remote_idx = 0;
    uint8_t  tx_key[32], rx_key[32];
    uint64_t born = mono_ms();

    Session() = default;
    Session(const Session&) = delete;
    Session& operator=(const Session&) = delete;
    ~Session() { sodium_memzero(tx_key, 32); sodium_memzero(rx_key, 32); }

    uint64_t age() const { return mono_ms() - born; }
    bool usable() const {
        return age() < REJECT_MS && tx_ctr.load(std::memory_order_relaxed) < MAX_MSGS;
    }

    // `pkt` has DATA_HDR bytes of room, then `n` plaintext bytes, then TAG
    // bytes of room. Encrypts in place; returns the frame length, or 0 if this
    // key must not be used any more.
    size_t seal(uint8_t* pkt, size_t n) {
        if (!usable()) return 0;
        uint64_t c = tx_ctr.fetch_add(1, std::memory_order_relaxed);
        pkt[0] = F_DATA; put32(pkt+1, remote_idx); put64(pkt+5, c);
        uint8_t nb[12]; nonce12(nb, c);
        crypto_aead_chacha20poly1305_ietf_encrypt(pkt+DATA_HDR, nullptr, pkt+DATA_HDR, n,
                                                  nullptr, 0, nullptr, nb, tx_key);
        return DATA_HDR + n + TAG;
    }

    // Decrypts in place. On success the plaintext is at pkt+DATA_HDR and
    // `newest` says whether this is the highest counter seen so far (only such
    // a packet may move the peer's address).
    bool open(uint8_t* pkt, size_t len, size_t& plain_len, bool& newest) {
        if (len < DATA_HDR + TAG || age() >= REJECT_MS) return false;
        uint64_t c = get64(pkt+5);
        if (c >= MAX_MSGS) return false;
        { std::lock_guard<std::mutex> lk(win_m); if (!fresh(c)) return false; }
        uint8_t nb[12]; nonce12(nb, c);
        if (crypto_aead_chacha20poly1305_ietf_decrypt(pkt+DATA_HDR, nullptr, nullptr,
                pkt+DATA_HDR, len-DATA_HDR, nullptr, 0, nb, rx_key) != 0) return false;
        // Re-check and mark only AFTER authentication, so forged packets can
        // neither advance the window nor burn a counter.
        std::lock_guard<std::mutex> lk(win_m);
        if (!fresh(c)) return false;
        newest = !any || c > max_ctr;
        mark(c);
        plain_len = len - DATA_HDR - TAG;
        return true;
    }

private:
    std::atomic<uint64_t> tx_ctr{0};
    static constexpr uint64_t WORDS = 64;                // 4096-bit ring
    static constexpr uint64_t WINDOW = (WORDS-1) * 64;   // usable window
    std::mutex win_m;
    uint64_t max_ctr = 0; bool any = false;
    uint64_t win[WORDS] = {};

    bool fresh(uint64_t c) const {
        if (!any || c > max_ctr) return true;
        if (max_ctr - c >= WINDOW) return false;
        return !(win[(c >> 6) % WORDS] >> (c & 63) & 1);
    }
    void mark(uint64_t c) {
        if (!any || c > max_ctr) {
            uint64_t from = any ? (max_ctr >> 6) : 0, to = c >> 6;
            uint64_t steps = std::min(to - from, WORDS);
            for (uint64_t i = 1; i <= steps; i++) win[(from + i) % WORDS] = 0;
            max_ctr = c; any = true;
        }
        win[(c >> 6) % WORDS] |= 1ull << (c & 63);
    }
};

// ── Handshake ────────────────────────────────────────────────────────────────
// mac1 only proves that the sender knows the responder's public key. It lets a
// responder drop scans and noise before doing any expensive curve operation.
inline void mac1(const Key& responder_pub, const uint8_t* d, size_t n, uint8_t out[16]) {
    uint8_t k[32]; static const char label[] = "ReVPN v2 mac1";
    crypto_generichash(k, 32, (const uint8_t*)label, sizeof(label)-1, responder_pub.data(), 32);
    crypto_generichash(out, 16, d, n, k, 32);
}
inline bool mac1_ok(const Key& my_pub, const uint8_t* pkt, size_t len) {
    if (len != INIT_LEN) return false;
    uint8_t m[16]; mac1(my_pub, pkt, INIT_LEN-16, m);
    return sodium_memcmp(m, pkt + INIT_LEN-16, 16) == 0;
}

struct HsInit {           // initiator, waiting for the response
    Sym s; Key e_priv{}; uint32_t local_idx = 0; bool live = false;
    void wipe() { sodium_memzero(e_priv.data(), 32); live = false; }
    ~HsInit() { wipe(); }
};
struct HsResp {           // responder, between reading msg 1 and writing msg 2
    Sym s; Key re{}, rs{}; uint32_t remote_idx = 0; uint64_t stamp = 0;
};

// -> e, es, s, ss
inline bool make_init(const Identity& me, const Key& rs, uint32_t local_idx,
                      HsInit& hs, uint8_t out[INIT_LEN]) {
    hs.s.init(); hs.s.mix_hash(rs.data(), 32);
    Key e_pub;
    randombytes_buf(hs.e_priv.data(), 32);
    crypto_scalarmult_base(e_pub.data(), hs.e_priv.data());
    hs.local_idx = local_idx;
    uint8_t* p = out; *p++ = F_INIT;
    memcpy(p, e_pub.data(), 32); hs.s.mix_hash(p, 32); p += 32;
    if (!hs.s.mix_dh(hs.e_priv, rs)) return false;
    hs.s.enc(p, me.pub.data(), 32); p += 32 + TAG;
    if (!hs.s.mix_dh(me.priv, rs)) return false;
    uint8_t pay[HS_PAY1]; put64(pay, fresh_stamp()); put32(pay+8, local_idx);
    hs.s.enc(p, pay, sizeof(pay)); p += sizeof(pay) + TAG;
    mac1(rs, out, (size_t)(p - out), p);
    hs.live = true;
    return true;
}

// Authenticates msg 1. The caller must still decide whether r.rs is allowed
// and whether r.stamp is newer than the last one from that key.
inline bool read_init(const Identity& me, const uint8_t* pkt, size_t len, HsResp& r) {
    if (len != INIT_LEN || pkt[0] != F_INIT) return false;
    const uint8_t* p = pkt + 1;
    r.s.init(); r.s.mix_hash(me.pub.data(), 32);
    memcpy(r.re.data(), p, 32); r.s.mix_hash(p, 32); p += 32;
    if (!r.s.mix_dh(me.priv, r.re)) return false;
    if (!r.s.dec(r.rs.data(), p, 32 + TAG)) return false;
    p += 32 + TAG;
    if (!r.s.mix_dh(me.priv, r.rs)) return false;
    uint8_t pay[HS_PAY1];
    if (!r.s.dec(pay, p, HS_PAY1 + TAG)) return false;
    r.stamp = get64(pay); r.remote_idx = get32(pay+8);
    return true;
}

// <- e, ee, se
inline bool make_resp(HsResp& r, uint32_t local_idx, uint8_t out[RESP_LEN], Session& ses) {
    Key e_priv, e_pub;
    randombytes_buf(e_priv.data(), 32);
    crypto_scalarmult_base(e_pub.data(), e_priv.data());
    uint8_t* p = out; *p++ = F_RESP; put32(p, r.remote_idx); p += 4;
    memcpy(p, e_pub.data(), 32); r.s.mix_hash(p, 32); p += 32;
    bool ok = r.s.mix_dh(e_priv, r.re) && r.s.mix_dh(e_priv, r.rs);
    sodium_memzero(e_priv.data(), 32);
    if (!ok) return false;
    uint8_t pay[HS_PAY2]; put32(pay, local_idx);
    r.s.enc(p, pay, sizeof(pay));
    ses.local_idx = local_idx; ses.remote_idx = r.remote_idx;
    r.s.split(ses.rx_key, ses.tx_key);
    return true;
}

// Works on a copy of the handshake state, so a forged response can't spoil a
// handshake that is still waiting for the real one.
inline bool read_resp(const Identity& me, const HsInit& hs, const uint8_t* pkt, size_t len,
                      Session& ses) {
    if (!hs.live || len != RESP_LEN || pkt[0] != F_RESP || get32(pkt+1) != hs.local_idx)
        return false;
    Sym s = hs.s;
    const uint8_t* p = pkt + 5;
    Key re; memcpy(re.data(), p, 32); s.mix_hash(p, 32); p += 32;
    if (!s.mix_dh(hs.e_priv, re) || !s.mix_dh(me.priv, re)) return false;
    uint8_t pay[HS_PAY2];
    if (!s.dec(pay, p, HS_PAY2 + TAG)) return false;
    ses.local_idx = hs.local_idx; ses.remote_idx = get32(pay);
    s.split(ses.tx_key, ses.rx_key);
    return true;
}

// ── Control box ──────────────────────────────────────────────────────────────
inline bool ctl_key(const Identity& me, const Key& peer, Key& out) {
    uint8_t dh[32];
    if (crypto_scalarmult(dh, me.priv.data(), peer.data()) != 0) return false;
    const Key& lo = std::min(me.pub, peer); const Key& hi = std::max(me.pub, peer);
    static const char label[] = "ReVPN v2 ctl";
    crypto_generichash_state g;
    crypto_generichash_init(&g, dh, 32, 32);
    crypto_generichash_update(&g, (const uint8_t*)label, sizeof(label)-1);
    crypto_generichash_update(&g, lo.data(), 32);
    crypto_generichash_update(&g, hi.data(), 32);
    crypto_generichash_final(&g, out.data(), 32);
    sodium_memzero(dh, 32);
    return true;
}
// Plaintext is type(1) | stamp(8) | body. The sender's VPN IP is authenticated
// as associated data, so a box can't be reflected back at its own sender.
inline size_t ctl_seal(const Key& k, uint32_t src_vpn, uint8_t type, uint64_t stamp,
                       const void* body, size_t n, uint8_t* out) {
    uint8_t pt[64];
    if (9 + n > sizeof(pt)) return 0;
    pt[0] = type; put64(pt+1, stamp); if (n) memcpy(pt+9, body, n);
    out[0] = F_CTL; memcpy(out+1, &src_vpn, 4);
    randombytes_buf(out+5, 24);
    crypto_aead_xchacha20poly1305_ietf_encrypt(out+CTL_HDR, nullptr, pt, 9+n, out, 5,
                                               nullptr, out+5, k.data());
    return CTL_HDR + 9 + n + TAG;
}
static constexpr size_t CTL_MAX = CTL_HDR + 64 + TAG;
inline bool ctl_open(const Key& k, const uint8_t* pkt, size_t len,
                     uint8_t& type, uint64_t& stamp, uint8_t body[64], size_t& n) {
    if (len < CTL_HDR + 9 + TAG || len > CTL_MAX) return false;
    uint8_t pt[64];
    if (crypto_aead_xchacha20poly1305_ietf_decrypt(pt, nullptr, nullptr, pkt+CTL_HDR,
            len-CTL_HDR, pkt, 5, pkt+5, k.data()) != 0) return false;
    type = pt[0]; stamp = get64(pt+1); n = len - CTL_HDR - TAG - 9;
    memcpy(body, pt+9, n);
    return true;
}

} // namespace sec
