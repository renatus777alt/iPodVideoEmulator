// SHA-1 and SHA-256, so no crypto library is needed.
#pragma once
#include "common.hpp"

inline u32 rol(u32 x, int n) { return (x << n) | (x >> (32 - n)); }
inline u32 ror(u32 x, int n) { return (x >> n) | (x << (32 - n)); }

inline Bytes sha_pad(const Bytes& in) {
    Bytes m = in;
    m.push_back(0x80);
    while (m.size() % 64 != 56) m.push_back(0);
    u64 bits = u64(in.size()) * 8;
    for (int i = 7; i >= 0; i--) m.push_back(u8(bits >> (8 * i)));
    return m;
}
inline u32 be32(const u8* p) { return (u32(p[0]) << 24) | (p[1] << 16) | (p[2] << 8) | p[3]; }

inline std::string sha1_hex(const Bytes& in) {
    u32 h[5] = {0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0};
    Bytes m = sha_pad(in);
    for (size_t c = 0; c < m.size(); c += 64) {
        u32 w[80];
        for (int i = 0; i < 16; i++) w[i] = be32(&m[c + 4 * i]);
        for (int i = 16; i < 80; i++) w[i] = rol(w[i-3] ^ w[i-8] ^ w[i-14] ^ w[i-16], 1);
        u32 a = h[0], b = h[1], cc = h[2], d = h[3], e = h[4];
        for (int i = 0; i < 80; i++) {
            u32 f, k;
            if (i < 20) f = (b & cc) | (~b & d), k = 0x5A827999;
            else if (i < 40) f = b ^ cc ^ d, k = 0x6ED9EBA1;
            else if (i < 60) f = (b & cc) | (b & d) | (cc & d), k = 0x8F1BBCDC;
            else f = b ^ cc ^ d, k = 0xCA62C1D6;
            u32 t = rol(a, 5) + f + e + k + w[i];
            e = d; d = cc; cc = rol(b, 30); b = a; a = t;
        }
        h[0] += a; h[1] += b; h[2] += cc; h[3] += d; h[4] += e;
    }
    std::string s;
    for (u32 v : h) s += fmt("%08x", v);
    return s;
}

inline std::string sha256_hex(const Bytes& in) {
    static const u32 K[64] = {
        0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
        0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
        0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
        0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
        0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
        0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
        0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
        0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
    u32 h[8] = {0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
    Bytes m = sha_pad(in);
    for (size_t c = 0; c < m.size(); c += 64) {
        u32 w[64], v[8];
        for (int i = 0; i < 16; i++) w[i] = be32(&m[c + 4 * i]);
        for (int i = 16; i < 64; i++)
            w[i] = w[i-16] + (ror(w[i-15],7) ^ ror(w[i-15],18) ^ (w[i-15] >> 3)) + w[i-7]
                 + (ror(w[i-2],17) ^ ror(w[i-2],19) ^ (w[i-2] >> 10));
        memcpy(v, h, sizeof v);
        for (int i = 0; i < 64; i++) {
            u32 t1 = v[7] + (ror(v[4],6) ^ ror(v[4],11) ^ ror(v[4],25)) + ((v[4] & v[5]) ^ (~v[4] & v[6])) + K[i] + w[i];
            u32 t2 = (ror(v[0],2) ^ ror(v[0],13) ^ ror(v[0],22)) + ((v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]));
            for (int j = 7; j > 0; j--) v[j] = v[j-1];
            v[4] += t1;
            v[0] = t1 + t2;
        }
        for (int i = 0; i < 8; i++) h[i] += v[i];
    }
    std::string s;
    for (u32 x : h) s += fmt("%08x", x);
    return s;
}
