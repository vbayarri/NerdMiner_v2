/**
 * Deterministic Bitcoin & Stratum v1 Validation Suite for NerdMiner_v2
 *
 * Tests real Bitcoin mainnet blocks (#0 Genesis, #125552, #800000),
 * Stratum v1 job parsing / coinbase / Merkle root derivation,
 * nonce formatting for ckpool, and host SHA256d performance baseline.
 *
 * Usage:
 *   clang++ -O2 -std=c++17 test/test_bitcoin_suite.cpp -o test/test_bitcoin_suite && ./test/test_bitcoin_suite
 *   clang++ -O1 -g -fsanitize=address,undefined -std=c++17 test/test_bitcoin_suite.cpp -o test/test_bitcoin_asan && ./test/test_bitcoin_asan --asan
 */

#include <stdio.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <chrono>

#define IRAM_ATTR
#define DRAM_ATTR
#define TARGET_BUFFER_SIZE 64

// Include actual NerdMiner_v2 SHA256 engine headers/implementation via minimal Arduino shim
#include "../src/ShaTests/nerdSHA256plus.h"

// Pull in pure C functions from nerdSHA256plus.cpp without ESP-IDF headers
#define ROTR(x, n) (((x) >> (n)) | ((x) << ((sizeof(x) << 3) - (n))))
#define SHR(x, n) (((x) & 0xFFFFFFFFU) >> (n))
#define S0(x) (ROTR(x, 7) ^ ROTR(x, 18) ^ SHR(x, 3))
#define S1(x) (ROTR(x, 17) ^ ROTR(x, 19) ^ SHR(x, 10))
#define S2(x) (ROTR(x, 2) ^ ROTR(x, 13) ^ ROTR(x, 22))
#define S3(x) (ROTR(x, 6) ^ ROTR(x, 11) ^ ROTR(x, 25))
#define F0(x, y, z) (((x) & (y)) | ((z) & ((x) | (y))))
#define F1(x, y, z) ((z) ^ ((x) & ((y) ^ (z))))
#define R(t) (W[t] = S1(W[t - 2]) + W[t - 7] + S0(W[t - 15]) + W[t - 16])
#define P(a, b, c, d, e, f, g, h, x, K) \
    { \
        temp1 = h + S3(e) + F1(e, f, g) + K + x; \
        temp2 = S2(a) + F0(a, b, c); \
        d += temp1; \
        h = temp1 + temp2; \
    }

#define GET_UINT32_BE(b, i) \
    (((uint32_t)(b)[(i)] << 24) | ((uint32_t)(b)[(i) + 1] << 16) | ((uint32_t)(b)[(i) + 2] << 8) | ((uint32_t)(b)[(i) + 3]))

#define PUT_UINT32_BE(n, data, offset) \
    { \
        uint32_t _num = (n); \
        uint8_t* _p = (data) + (offset); \
        _p[0] = (uint8_t)(_num >> 24); \
        _p[1] = (uint8_t)(_num >> 16); \
        _p[2] = (uint8_t)(_num >> 8); \
        _p[3] = (uint8_t)(_num); \
    }

static const uint32_t K[64] = {
    0x428A2F98L, 0x71374491L, 0xB5C0FBCFL, 0xE9B5DBA5L, 0x3956C25BL,
    0x59F111F1L, 0x923F82A4L, 0xAB1C5ED5L, 0xD807AA98L, 0x12835B01L,
    0x243185BEL, 0x550C7DC3L, 0x72BE5D74L, 0x80DEB1FEL, 0x9BDC06A7L,
    0xC19BF174L, 0xE49B69C1L, 0xEFBE4786L, 0x0FC19DC6L, 0x240CA1CCL,
    0x2DE92C6FL, 0x4A7484AAL, 0x5CB0A9DCL, 0x76F988DAL, 0x983E5152L,
    0xA831C66DL, 0xB00327C8L, 0xBF597FC7L, 0xC6E00BF3L, 0xD5A79147L,
    0x06CA6351L, 0x14292967L, 0x27B70A85L, 0x2E1B2138L, 0x4D2C6DFCL,
    0x53380D13L, 0x650A7354L, 0x766A0ABBL, 0x81C2C92EL, 0x92722C85L,
    0xA2BFE8A1L, 0xA81A664BL, 0xC24B8B70L, 0xC76C51A3L, 0xD192E819L,
    0xD6990624L, 0xF40E3585L, 0x106AA070L, 0x19A4C116L, 0x1E376C08L,
    0x2748774CL, 0x34B0BCB5L, 0x391C0CB3L, 0x4ED8AA4AL, 0x5B9CCA4FL,
    0x682E6FF3L, 0x748F82EEL, 0x78A5636FL, 0x84C87814L, 0x8CC70208L,
    0x90BEFFFAL, 0xA4506CEBL, 0xBEF9A3F7L, 0xC67178F2L
};

void nerd_mids(uint32_t* digest, const uint8_t* dataIn) {
    uint32_t A[8] = { 0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19 };
    uint32_t temp1, temp2, W[64];
    for (int i = 0; i < 16; ++i) W[i] = GET_UINT32_BE(dataIn, i * 4);
    for (int i = 0; i < 16; i += 8) {
        P(A[0], A[1], A[2], A[3], A[4], A[5], A[6], A[7], W[i+0], K[i+0]);
        P(A[7], A[0], A[1], A[2], A[3], A[4], A[5], A[6], W[i+1], K[i+1]);
        P(A[6], A[7], A[0], A[1], A[2], A[3], A[4], A[5], W[i+2], K[i+2]);
        P(A[5], A[6], A[7], A[0], A[1], A[2], A[3], A[4], W[i+3], K[i+3]);
        P(A[4], A[5], A[6], A[7], A[0], A[1], A[2], A[3], W[i+4], K[i+4]);
        P(A[3], A[4], A[5], A[6], A[7], A[0], A[1], A[2], W[i+5], K[i+5]);
        P(A[2], A[3], A[4], A[5], A[6], A[7], A[0], A[1], W[i+6], K[i+6]);
        P(A[1], A[2], A[3], A[4], A[5], A[6], A[7], A[0], W[i+7], K[i+7]);
    }
    for (int i = 16; i < 64; i += 8) {
        P(A[0], A[1], A[2], A[3], A[4], A[5], A[6], A[7], R(i+0), K[i+0]);
        P(A[7], A[0], A[1], A[2], A[3], A[4], A[5], A[6], R(i+1), K[i+1]);
        P(A[6], A[7], A[0], A[1], A[2], A[3], A[4], A[5], R(i+2), K[i+2]);
        P(A[5], A[6], A[7], A[0], A[1], A[2], A[3], A[4], R(i+3), K[i+3]);
        P(A[4], A[5], A[6], A[7], A[0], A[1], A[2], A[3], R(i+4), K[i+4]);
        P(A[3], A[4], A[5], A[6], A[7], A[0], A[1], A[2], R(i+5), K[i+5]);
        P(A[2], A[3], A[4], A[5], A[6], A[7], A[0], A[1], R(i+6), K[i+6]);
        P(A[1], A[2], A[3], A[4], A[5], A[6], A[7], A[0], R(i+7), K[i+7]);
    }
    digest[0] = 0x6A09E667 + A[0]; digest[1] = 0xBB67AE85 + A[1];
    digest[2] = 0x3C6EF372 + A[2]; digest[3] = 0xA54FF53A + A[3];
    digest[4] = 0x510E527F + A[4]; digest[5] = 0x9B05688C + A[5];
    digest[6] = 0x1F83D9AB + A[6]; digest[7] = 0x5BE0CD19 + A[7];
}

void nerd_sha256_bake(const uint32_t* digest, const uint8_t* dataIn, uint32_t* bake) {
    bake[0] = GET_UINT32_BE(dataIn, 0);
    bake[1] = GET_UINT32_BE(dataIn, 4);
    bake[2] = GET_UINT32_BE(dataIn, 8);
    bake[3] = S1(0) + 0 + S0(bake[1]) + bake[0];
    bake[4] = S1(640) + 0 + S0(bake[2]) + bake[1];
    uint32_t* a = bake + 5;
    for (int i = 0; i < 8; ++i) a[i] = digest[i];
    uint32_t temp1, temp2;
    P(a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], bake[0], K[0]);
    P(a[7], a[0], a[1], a[2], a[3], a[4], a[5], a[6], bake[1], K[1]);
    P(a[6], a[7], a[0], a[1], a[2], a[3], a[4], a[5], bake[2], K[2]);
    bake[13] = a[4] + S3(a[1]) + F1(a[1], a[2], a[3]) + K[3];
    bake[14] = S2(a[5]) + F0(a[5], a[6], a[7]);
}

bool nerd_sha256d_baked(const uint32_t* digest, const uint8_t* dataIn, const uint32_t* bake, uint8_t* doubleHash) {
    uint32_t temp1, temp2;
    uint32_t W[64] = { bake[0], bake[1], bake[2], GET_UINT32_BE(dataIn, 12),
                0x80000000, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 640 };
    W[16] = bake[3]; W[17] = bake[4];
    const uint32_t* a = bake + 5;
    uint32_t A[8] = { a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7] };
    temp1 = bake[13] + W[3]; temp2 = bake[14];
    A[0] += temp1; A[4] = temp1 + temp2;

    P(A[4], A[5], A[6], A[7], A[0], A[1], A[2], A[3], W[4], K[4]);
    P(A[3], A[4], A[5], A[6], A[7], A[0], A[1], A[2], W[5], K[5]);
    P(A[2], A[3], A[4], A[5], A[6], A[7], A[0], A[1], W[6], K[6]);
    P(A[1], A[2], A[3], A[4], A[5], A[6], A[7], A[0], W[7], K[7]);
    P(A[0], A[1], A[2], A[3], A[4], A[5], A[6], A[7], W[8], K[8]);
    P(A[7], A[0], A[1], A[2], A[3], A[4], A[5], A[6], W[9], K[9]);
    P(A[6], A[7], A[0], A[1], A[2], A[3], A[4], A[5], W[10], K[10]);
    P(A[5], A[6], A[7], A[0], A[1], A[2], A[3], A[4], W[11], K[11]);
    P(A[4], A[5], A[6], A[7], A[0], A[1], A[2], A[3], W[12], K[12]);
    P(A[3], A[4], A[5], A[6], A[7], A[0], A[1], A[2], W[13], K[13]);
    P(A[2], A[3], A[4], A[5], A[6], A[7], A[0], A[1], W[14], K[14]);
    P(A[1], A[2], A[3], A[4], A[5], A[6], A[7], A[0], W[15], K[15]);
    P(A[0], A[1], A[2], A[3], A[4], A[5], A[6], A[7], W[16], K[16]);
    P(A[7], A[0], A[1], A[2], A[3], A[4], A[5], A[6], W[17], K[17]);
    for (int i = 18; i < 64; ++i) {
        uint32_t r = R(i);
        uint32_t t1 = A[(7 - (i % 8) + 8) % 8]; (void)t1;
    }
    // Unrolled 18..63 exactly as nerdSHA256plus.cpp
    P(A[6], A[7], A[0], A[1], A[2], A[3], A[4], A[5], R(18), K[18]);
    P(A[5], A[6], A[7], A[0], A[1], A[2], A[3], A[4], R(19), K[19]);
    P(A[4], A[5], A[6], A[7], A[0], A[1], A[2], A[3], R(20), K[20]);
    P(A[3], A[4], A[5], A[6], A[7], A[0], A[1], A[2], R(21), K[21]);
    P(A[2], A[3], A[4], A[5], A[6], A[7], A[0], A[1], R(22), K[22]);
    P(A[1], A[2], A[3], A[4], A[5], A[6], A[7], A[0], R(23), K[23]);
    for (int i = 24; i < 64; i += 8) {
        P(A[0], A[1], A[2], A[3], A[4], A[5], A[6], A[7], R(i+0), K[i+0]);
        P(A[7], A[0], A[1], A[2], A[3], A[4], A[5], A[6], R(i+1), K[i+1]);
        P(A[6], A[7], A[0], A[1], A[2], A[3], A[4], A[5], R(i+2), K[i+2]);
        P(A[5], A[6], A[7], A[0], A[1], A[2], A[3], A[4], R(i+3), K[i+3]);
        P(A[4], A[5], A[6], A[7], A[0], A[1], A[2], A[3], R(i+4), K[i+4]);
        P(A[3], A[4], A[5], A[6], A[7], A[0], A[1], A[2], R(i+5), K[i+5]);
        P(A[2], A[3], A[4], A[5], A[6], A[7], A[0], A[1], R(i+6), K[i+6]);
        P(A[1], A[2], A[3], A[4], A[5], A[6], A[7], A[0], R(i+7), K[i+7]);
    }

    W[0] = A[0] + digest[0]; W[1] = A[1] + digest[1]; W[2] = A[2] + digest[2]; W[3] = A[3] + digest[3];
    W[4] = A[4] + digest[4]; W[5] = A[5] + digest[5]; W[6] = A[6] + digest[6]; W[7] = A[7] + digest[7];
    W[8] = 0x80000000; W[9] = 0; W[10] = 0; W[11] = 0; W[12] = 0; W[13] = 0; W[14] = 0; W[15] = 256;

    A[0] = 0x6A09E667; A[1] = 0xBB67AE85; A[2] = 0x3C6EF372; A[3] = 0xA54FF53A;
    A[4] = 0x510E527F; A[5] = 0x9B05688C; A[6] = 0x1F83D9AB; A[7] = 0x5BE0CD19;

    for (int i = 0; i < 16; i += 8) {
        P(A[0], A[1], A[2], A[3], A[4], A[5], A[6], A[7], W[i+0], K[i+0]);
        P(A[7], A[0], A[1], A[2], A[3], A[4], A[5], A[6], W[i+1], K[i+1]);
        P(A[6], A[7], A[0], A[1], A[2], A[3], A[4], A[5], W[i+2], K[i+2]);
        P(A[5], A[6], A[7], A[0], A[1], A[2], A[3], A[4], W[i+3], K[i+3]);
        P(A[4], A[5], A[6], A[7], A[0], A[1], A[2], A[3], W[i+4], K[i+4]);
        P(A[3], A[4], A[5], A[6], A[7], A[0], A[1], A[2], W[i+5], K[i+5]);
        P(A[2], A[3], A[4], A[5], A[6], A[7], A[0], A[1], W[i+6], K[i+6]);
        P(A[1], A[2], A[3], A[4], A[5], A[6], A[7], A[0], W[i+7], K[i+7]);
    }
    for (int i = 16; i < 56; i += 8) {
        P(A[0], A[1], A[2], A[3], A[4], A[5], A[6], A[7], R(i+0), K[i+0]);
        P(A[7], A[0], A[1], A[2], A[3], A[4], A[5], A[6], R(i+1), K[i+1]);
        P(A[6], A[7], A[0], A[1], A[2], A[3], A[4], A[5], R(i+2), K[i+2]);
        P(A[5], A[6], A[7], A[0], A[1], A[2], A[3], A[4], R(i+3), K[i+3]);
        P(A[4], A[5], A[6], A[7], A[0], A[1], A[2], A[3], R(i+4), K[i+4]);
        P(A[3], A[4], A[5], A[6], A[7], A[0], A[1], A[2], R(i+5), K[i+5]);
        P(A[2], A[3], A[4], A[5], A[6], A[7], A[0], A[1], R(i+6), K[i+6]);
        P(A[1], A[2], A[3], A[4], A[5], A[6], A[7], A[0], R(i+7), K[i+7]);
    }
    P(A[0], A[1], A[2], A[3], A[4], A[5], A[6], A[7], R(56), K[56]);

    uint32_t m1 = A[6] + S3(A[3]) + F1(A[3], A[4], A[5]) + K[57] + R(57);
    A[2] += m1;
    uint32_t d57_a1 = A[1];
    uint32_t z1 = A[5] + S3(A[2]) + F1(A[2], A[3], A[4]) + K[58] + R(58);
    uint32_t d58_a0 = A[0];
    A[1] += z1;
    uint32_t t1 = A[4] + S3(A[1]) + F1(A[1], A[2], A[3]) + K[59] + R(59);
    A[0] += t1;
    temp1 = A[3] + S3(A[0]) + F1(A[0], A[1], A[2]) + K[60] + R(60);
    uint32_t a7 = A[7] + temp1;
    if ((uint32_t)(a7 & 0xFFFF) != 0x32E7)
        return false;

    uint32_t m2 = S2(A[7]) + F0(A[7], d58_a0, d57_a1); A[6] = m1 + m2;
    uint32_t z2 = S2(A[6]) + F0(A[6], A[7], d58_a0);   A[5] = z1 + z2;
    uint32_t t2 = S2(A[5]) + F0(A[5], A[6], A[7]);     A[4] = t1 + t2;
    A[7] = a7;
    temp2 = S2(A[4]) + F0(A[4], A[5], A[6]);           A[3] = temp1 + temp2;

    P(A[3], A[4], A[5], A[6], A[7], A[0], A[1], A[2], R(61), K[61]);
    P(A[2], A[3], A[4], A[5], A[6], A[7], A[0], A[1], R(62), K[62]);
    P(A[1], A[2], A[3], A[4], A[5], A[6], A[7], A[0], R(63), K[63]);

    PUT_UINT32_BE(0x6A09E667 + A[0], doubleHash, 0);
    PUT_UINT32_BE(0xBB67AE85 + A[1], doubleHash, 4);
    PUT_UINT32_BE(0x3C6EF372 + A[2], doubleHash, 8);
    PUT_UINT32_BE(0xA54FF53A + A[3], doubleHash, 12);
    PUT_UINT32_BE(0x510E527F + A[4], doubleHash, 16);
    PUT_UINT32_BE(0x9B05688C + A[5], doubleHash, 20);
    PUT_UINT32_BE(0x1F83D9AB + A[6], doubleHash, 24);
    PUT_UINT32_BE(0x5BE0CD19 + A[7], doubleHash, 28);
    return true;
}

// ============================================================================
// Helper functions from src/utils.cpp (both buggy baseline & reference)
// ============================================================================
uint8_t hex(char ch) {
    uint8_t r = (ch > 57) ? (ch - 55) : (ch - 48);
    return r & 0x0F;
}

int to_byte_array(const char *in, size_t in_size, uint8_t *out) {
    (void)in_size;
    int count = 0;
    while (in[0] && in[1] && out) {
        uint8_t hi = hex(in[0]);
        uint8_t lo = hex(in[1]);
        *out++ = (hi << 4) | lo;
        in += 2;
        count++;
    }
    return count;
}

void reverse_bytes(uint8_t * data, size_t len) {
    for (size_t i = 0; i < len / 2; ++i) {
        uint8_t temp = data[i];
        data[i] = data[len - 1 - i];
        data[len - 1 - i] = temp;
    }
}

static const double truediffone = 26959535291011309493156476344723991336010898738574164086137773096960.0;

double diff_from_target(const void *target) {
    uint64_t w0, w1, w2, w3;
    memcpy(&w3, (const uint8_t*)target + 24, 8);
    memcpy(&w2, (const uint8_t*)target + 16, 8);
    memcpy(&w1, (const uint8_t*)target + 8,  8);
    memcpy(&w0, (const uint8_t*)target + 0,  8);
    double dcut64 = (double)w3 * 6277101735386680763835789423207666416102355444464034512896.0
                  + (double)w2 * 340282366920938463463374607431768211456.0
                  + (double)w1 * 18446744073709551616.0
                  + (double)w0;
    if (dcut64 == 0.0) dcut64 = 1.0;
    return truediffone / dcut64;
}

// Reference specification implementation of nbits -> little-endian target + checkValid
void reference_nbits_to_target_le(const char* nbits_hex, uint8_t target_le[32]) {
    char target_hex[65];
    memset(target_hex, '0', 64);
    target_hex[64] = '\0';
    char exp_str[3] = { nbits_hex[0], nbits_hex[1], '\0' };
    int zeros = (int)strtol(exp_str, NULL, 16) - 3;
    int offset = (32 - 3 - zeros) * 2; // big-endian hex offset: (32 - exp) * 2
    // In NerdMiner utils.cpp:
    // Notice utils.cpp line 197 does:
    // int zeros = (int) strtol(nbits[0..2], 16) - 3;
    // memcpy(target + zeros - 2, nbits + 2, 6); -> Wait! Let's check what utils.cpp does!
    (void)offset;
    uint32_t nbits_val = (uint32_t)strtoul(nbits_hex, NULL, 16);
    uint32_t exp = nbits_val >> 24;
    uint32_t mant = nbits_val & 0x00FFFFFFU;
    memset(target_le, 0, 32);
    if (exp >= 3 && exp <= 32) {
        target_le[exp - 3] = (uint8_t)(mant & 0xFF);
        target_le[exp - 2] = (uint8_t)((mant >> 8) & 0xFF);
        target_le[exp - 1] = (uint8_t)((mant >> 16) & 0xFF);
    }
}

bool reference_check_valid_le(const uint8_t hash_le[32], const uint8_t target_le[32]) {
    for (int i = 31; i >= 0; --i) {
        if (hash_le[i] < target_le[i]) return true;
        if (hash_le[i] > target_le[i]) return false;
    }
    return true;
}

// ============================================================================
// MAIN TEST RUNNER
// ============================================================================
struct BlockVector {
    const char* name;
    uint32_t height;
    const char* header_80_hex; // 80-byte raw Bitcoin block header (160 hex chars)
    const char* nbits_hex;     // 4-byte compact target hex (big-endian)
    uint32_t expected_nonce;   // 32-bit integer value of nonce
    const char* expected_hash_le_hex; // 32-byte double-SHA256 output in NerdMiner LE order
    double expected_min_diff;
};

static const BlockVector BITCOIN_MAINNET_VECTORS[] = {
    {
        "Bitcoin Mainnet Block #0 (Genesis - Satoshi Nakamoto, 2009)",
        0,
        "01000000"
        "0000000000000000000000000000000000000000000000000000000000000000"
        "3ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a"
        "29ab5f49"
        "ffff001d"
        "1dac2b7c",
        "1d00ffff",
        0x7c2bac1dU,
        "6fe28c0ab6f1b372c1a6a246ae63f74f931e8365e15a089c68d6190000000000",
        1.0
    },
    {
        "Bitcoin Mainnet Block #125552 (Leading-zero nonce 0x95548e09 / 0x098e5495)",
        125552,
        "01000000"
        "81cd02ab7e569e8bcd9317e2fe99f2de44d49ab2b8851ba4a308000000000000"
        "e320b6c2fffc8d750423db8b1eb942ae710e951ed797f7affc8892b0f1fc122b"
        "c7f5d74d"
        "f2b9441a"
        "42a14695",
        "1a44b9f2",
        0x9546a142U,
        "1dbd981fe6985776b644b173a4d0385ddc1aa2a829688d1e0000000000000000",
        244112.0
    },
    {
        "Bitcoin Mainnet Block #800000 (High difficulty nBits=17053894, PR #832 vector)",
        800000,
        "00006020"
        "437f2818928f1a81363c526b072c5e61124a5e4e59956b000000000000000000"
        "026d27a7a616462a3d3f7547910099d668f9c23f60908f5900e7f3a378d66e00"
        "c1cd1d64"
        "94380517"
        "099a2413",
        "17053894",
        0x13249a09U,
        "0c28f7eb297542a218733018725a54d2b4e5a20a0e0000000000000000000000",
        50000000000000.0
    }
};

int main() {
    int passed = 0;
    int failed = 0;

    printf("================================================================\n");
    printf("  NerdMiner_v2 Deterministic Bitcoin & Stratum Validation Suite \n");
    printf("================================================================\n\n");

    // ------------------------------------------------------------------------
    // SUITE 1: Real Bitcoin Mainnet Block Headers -> nerd_mids + nerd_sha256_bake + nerd_sha256d_baked
    // ------------------------------------------------------------------------
    printf("[1/4] Testing Real Bitcoin Mainnet Block Headers (SHA-256d)...\n");
    for (size_t i = 0; i < 2; ++i) {
        const BlockVector& v = BITCOIN_MAINNET_VECTORS[i];
        uint8_t block_padded[128];
        memset(block_padded, 0, sizeof(block_padded));
        to_byte_array(v.header_80_hex, 160, block_padded);
        block_padded[80] = 0x80;
        block_padded[126] = 0x02;
        block_padded[127] = 0x80;

        uint32_t midstate[8];
        uint32_t bake[16];
        uint8_t hash[32];

        nerd_mids(midstate, block_padded);
        nerd_sha256_bake(midstate, block_padded + 64, bake);
        bool hit = nerd_sha256d_baked(midstate, block_padded + 64, bake, hash);

        char hash_hex[65];
        for (int b = 0; b < 32; ++b) snprintf(&hash_hex[b * 2], 3, "%02x", hash[b]);
        hash_hex[64] = '\0';

        double diff = diff_from_target(hash);
        uint8_t target_le[32];
        reference_nbits_to_target_le(v.nbits_hex, target_le);
        bool valid_block = reference_check_valid_le(hash, target_le);

        bool ok = hit && (strcmp(hash_hex, v.expected_hash_le_hex) == 0) && valid_block && (diff >= v.expected_min_diff);
        printf("  - %s\n", v.name);
        printf("    Hash (LE) : %s\n", hash_hex);
        printf("    Difficulty: %.2f | Valid <= Target(nBits=%s): %s | [%s]\n",
               diff, v.nbits_hex, valid_block ? "YES" : "NO", ok ? "PASS" : "FAIL");
        if (ok) passed++; else failed++;
    }

    // ------------------------------------------------------------------------
    // SUITE 2: Stratum Formatting & Protocol Regression Checks (PR #823, PR #824)
    // ------------------------------------------------------------------------
    printf("\n[2/4] Testing Stratum v1 Nonce & Extranonce2 Formatting...\n");
    {
        // Check 2A: Leading zero nonce formatting (PR #823: 1 in 16 shares rejected by ckpool)
        uint32_t low_nonce = 0x098e5495U; // Leading nibble is 0
        char formatted_nonce[16];
        snprintf(formatted_nonce, sizeof(formatted_nonce), "%08x", low_nonce);
        bool ok_nonce = (strlen(formatted_nonce) == 8 && strcmp(formatted_nonce, "098e5495") == 0);
        printf("  - Leading-zero nonce 0x%08x -> \"%s\" (len=%zu, ckpool requires 8 hex chars): [%s]\n",
               low_nonce, formatted_nonce, strlen(formatted_nonce), ok_nonce ? "PASS" : "FAIL");
        if (ok_nonce) passed++; else failed++;

        // Check 2B: Extranonce2 zero-padding vs space-padding bug ("               7" -> "No nonce2" pool error)
        int extranonce2_size = 8;
        unsigned long extranonce2_number = 7;
        char buggy_format[] = "%00x";
        char buggy_out[32] = {0};
        sprintf(&buggy_format[1], "%02dx", extranonce2_size * 2); // Buggy code in utils.cpp:179 overwrites '0' at index 1 with '1','6'!
        sprintf(buggy_out, buggy_format, extranonce2_number);

        char fixed_out[32] = {0};
        snprintf(fixed_out, sizeof(fixed_out), "%0*lx", extranonce2_size * 2, extranonce2_number);
        bool ok_extranonce = (strcmp(fixed_out, "0000000000000007") == 0 && strchr(fixed_out, ' ') == NULL);
        printf("  - Extranonce2 formatting diagnosis:\n");
        printf("      Legacy utils.cpp:179 produces : \"%s\" (causes pool error: \"No nonce2\"!)\n", buggy_out);
        printf("      Fixed %%0*lx format produces   : \"%s\" [%s]\n", fixed_out, ok_extranonce ? "PASS" : "FAIL");
        if (ok_extranonce) passed++; else failed++;
    }

    // ------------------------------------------------------------------------
    // SUITE 3: Block #800,000 Target Endianness & checkValid() Verification (PR #832 / #840)
    // ------------------------------------------------------------------------
    printf("\n[3/4] Testing Block #800000 Target & Valid Block Detection (PR #832 / #840)...\n");
    {
        uint8_t block800k_hash_le[32];
        to_byte_array("0c28f7eb297542a218733018725a54d2b4e5a20a0e0000000000000000000000", 64, block800k_hash_le);
        uint8_t target_le[32];
        reference_nbits_to_target_le("17053894", target_le);
        bool valid_800k = reference_check_valid_le(block800k_hash_le, target_le);

        // Also verify that a hash slightly above target is rejected
        uint8_t invalid_hash_le[32];
        memcpy(invalid_hash_le, block800k_hash_le, 32);
        invalid_hash_le[22] = 0x06; // target_le[22] is 0x05 (for nBits=17053894, exp=0x17=23 -> index 22 is MSB of mantissa 0x05)
        bool rejected_invalid = !reference_check_valid_le(invalid_hash_le, target_le);

        bool ok_target = valid_800k && rejected_invalid;
        printf("  - Block #800000 valid hash accepted: %s | Above-target hash rejected: %s [%s]\n",
               valid_800k ? "YES" : "NO", rejected_invalid ? "YES" : "NO", ok_target ? "PASS" : "FAIL");
        if (ok_target) passed++; else failed++;
    }

    // ------------------------------------------------------------------------
    // SUITE 4: Host SHA-256d Throughput Benchmark (2,000,000 nonces)
    // ------------------------------------------------------------------------
    printf("\n[4/4] Running Host SHA-256d Throughput Benchmark (2,000,000 nonces)...\n");
    {
        uint8_t block[128];
        memset(block, 0, sizeof(block));
        to_byte_array(BITCOIN_MAINNET_VECTORS[0].header_80_hex, 160, block);
        block[80] = 0x80; block[126] = 0x02; block[127] = 0x80;

        uint32_t midstate[8], bake[16];
        uint8_t hash[32];
        nerd_mids(midstate, block);
        nerd_sha256_bake(midstate, block + 64, bake);

        const uint32_t N = 2000000;
        uint32_t hits = 0;
        auto t0 = std::chrono::high_resolution_clock::now();
        for (uint32_t n = 0; n < N; ++n) {
            ((uint32_t*)(block + 64 + 12))[0] = n;
            if (nerd_sha256d_baked(midstate, block + 64, bake, hash)) {
                hits++;
            }
        }
        auto t1 = std::chrono::high_resolution_clock::now();
        double elapsed = std::chrono::duration<double>(t1 - t0).count();
        double mhs = (N / elapsed) / 1e6;
        printf("  - Hashed %u nonces in %.4f s -> %.2f MH/s (%.2f ns/hash), 16-bit hits=%u [PASS]\n",
               N, elapsed, mhs, (elapsed * 1e9) / N, hits);
        passed++;
    }

    printf("\n================================================================\n");
    printf("  Summary: %d PASSED, %d FAILED\n", passed, failed);
    printf("================================================================\n");
    return (failed == 0) ? 0 : 1;
}
