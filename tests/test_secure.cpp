// Unit tests for engine/secure.hpp.   Run with: tests/run.sh
#include "../engine/secure.hpp"
#include <memory>
#include <thread>
#include <vector>
using namespace sec;

static int fails = 0, checks = 0;
#define CHECK(c) do { checks++; if (!(c)) { fails++; printf("FAIL line %d: %s\n", __LINE__, #c); } } while (0)

static Identity newid() {
    Identity i; randombytes_buf(i.priv.data(), 32);
    crypto_scalarmult_base(i.pub.data(), i.priv.data()); return i;
}
struct Pair { Session a, b; };
static void handshake(Pair& p) {
    Identity A = newid(), B = newid(); HsInit hi; HsResp hr;
    uint8_t m1[INIT_LEN], m2[RESP_LEN];
    CHECK(make_init(A, B.pub, 11, hi, m1)); CHECK(mac1_ok(B.pub, m1, sizeof m1));
    CHECK(read_init(B, m1, sizeof m1, hr)); CHECK(hr.rs == A.pub); CHECK(hr.remote_idx == 11);
    CHECK(make_resp(hr, 22, m2, p.b)); CHECK(read_resp(A, hi, m2, sizeof m2, p.a));
}
static std::vector<uint8_t> msg(Session& s, const char* t) {
    size_t n = strlen(t); std::vector<uint8_t> v(DATA_HDR + n + TAG);
    memcpy(v.data()+DATA_HDR, t, n); CHECK(s.seal(v.data(), n) == v.size()); return v;
}
static bool opens(Session& s, std::vector<uint8_t> v, bool* newest = nullptr) {
    size_t n; bool nw = false; bool ok = s.open(v.data(), v.size(), n, nw);
    if (newest) *newest = nw;
    return ok;
}

int main() {
    if (sodium_init() < 0) return 2;

    { // both directions, wrong direction, every single-byte corruption
        Pair p; handshake(p);
        CHECK(p.a.remote_idx == 22 && p.b.remote_idx == 11);
        auto m = msg(p.a, "hello"); size_t n; bool nw; auto c = m;
        CHECK(memcmp(m.data()+DATA_HDR, "hello", 5) != 0);
        CHECK(!opens(p.a, m));
        for (size_t i = 5; i < m.size(); i++) { auto x = m; x[i] ^= 1; CHECK(!opens(p.b, x)); }
        for (size_t l = 0; l < m.size(); l++) { auto x = m; x.resize(l); CHECK(!opens(p.b, x)); }
        CHECK(p.b.open(c.data(), c.size(), n, nw) && n == 5 && nw && !memcmp(c.data()+DATA_HDR, "hello", 5));
        CHECK(!opens(p.b, m));                       // replay
        CHECK(opens(p.a, msg(p.b, "back")));
    }
    { // replay window: reordering accepted once, too old refused
        Pair p; handshake(p); std::vector<std::vector<uint8_t>> v;
        for (int i = 0; i < 6000; i++) v.push_back(msg(p.a, "x"));
        bool nw;
        CHECK(opens(p.b, v[100], &nw) && nw); CHECK(opens(p.b, v[5], &nw) && !nw);
        CHECK(!opens(p.b, v[5])); CHECK(opens(p.b, v[0])); CHECK(!opens(p.b, v[0]));
        CHECK(opens(p.b, v[5000])); CHECK(!opens(p.b, v[50]));
        int ok = 0, again = 0;
        for (int i = 0; i < 6000; i++) ok += opens(p.b, v[i]);
        for (int i = 0; i < 6000; i++) again += opens(p.b, v[i]);
        CHECK(again == 0); CHECK(ok > 4500 && ok < 6000);
    }
    { // concurrent receivers (server workers): each packet accepted exactly once
        Pair p; handshake(p); std::vector<std::vector<uint8_t>> v;
        for (int i = 0; i < 3000; i++) v.push_back(msg(p.a, "x"));
        std::atomic<int> ok{0}; std::vector<std::thread> t;
        for (int k = 0; k < 4; k++) t.emplace_back([&]{ for (auto& m : v) ok += opens(p.b, m); });
        for (auto& x : t) x.join();
        CHECK(ok == 3000);
    }
    { // handshake: tampering, wrong responder, forged reply leaves state intact
        Identity A = newid(), B = newid(), C = newid(); HsInit hi; uint8_t m1[INIT_LEN], m2[RESP_LEN];
        CHECK(make_init(A, B.pub, 1, hi, m1));
        CHECK(!mac1_ok(C.pub, m1, sizeof m1));
        for (size_t i = 0; i < INIT_LEN-16; i++) {
            uint8_t x[INIT_LEN]; memcpy(x, m1, sizeof x); x[i] ^= 0x40; HsResp r;
            CHECK(!mac1_ok(B.pub, x, sizeof x)); CHECK(!read_init(B, x, sizeof x, r));
        }
        HsResp r; Session sb, sa;
        CHECK(!read_init(C, m1, sizeof m1, r)); CHECK(read_init(B, m1, sizeof m1, r));
        CHECK(make_resp(r, 2, m2, sb));
        for (size_t i = 0; i < RESP_LEN; i++) {
            uint8_t x[RESP_LEN]; memcpy(x, m2, sizeof x); x[i] ^= 0x40; Session s;
            // X25519 ignores the top bit of a point, but the transcript hash doesn't
            CHECK(!read_resp(A, hi, x, sizeof x, s));
        }
        CHECK(read_resp(A, hi, m2, sizeof m2, sa)); CHECK(opens(sb, msg(sa, "ok")));
    }
    { // low-order public keys must not produce a session
        Identity A = newid(); HsInit hi; uint8_t m1[INIT_LEN]; Key low{}; low[0] = 1; Key out;
        CHECK(!make_init(A, low, 1, hi, m1)); CHECK(!ctl_key(A, low, out));
    }
    { // control box: same key both sides; sender address is authenticated
        Identity A = newid(), B = newid(), C = newid(); Key ka, kb, kc;
        CHECK(ctl_key(A, B.pub, ka) && ctl_key(B, A.pub, kb) && ctl_key(C, A.pub, kc));
        CHECK(ka == kb && ka != kc);
        uint8_t b[CTL_MAX], body[64], t; uint64_t st; size_t n;
        size_t l = ctl_seal(ka, 0x0a0b0c0d, 3, 77, "abc", 3, b);
        CHECK(ctl_open(kb, b, l, t, st, body, n) && t == 3 && st == 77 && n == 3 && !memcmp(body, "abc", 3));
        CHECK(!ctl_open(kc, b, l, t, st, body, n));
        for (size_t i = 1; i < l; i++) { b[i] ^= 1; CHECK(!ctl_open(kb, b, l, t, st, body, n)); b[i] ^= 1; }
    }
    { // keys: text round trip, stamps strictly increase
        Identity A = newid(); Key k; std::string s = b64(A.pub);
        CHECK(from_b64(s, k) && k == A.pub); CHECK(!from_b64(s.substr(1), k));
        CHECK(!from_b64(s + "AAAA", k)); CHECK(!from_b64("", k));
        uint64_t p = 0; for (int i = 0; i < 1000; i++) { uint64_t x = fresh_stamp(); CHECK(x > p); p = x; }
    }
    printf("secure.hpp: %d checks, %d failed\n", checks, fails);
    return fails ? 1 : 0;
}
