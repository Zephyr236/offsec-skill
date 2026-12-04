/*
 * bypass_t03.c -- key generator for crackme_t03.
 *
 * Constraint: SHA256(key || SALT)[0..15] == MAGIC, i.e. 128 bits of the
 * digest are fixed. SHA-256 is a one-way compression function, so the only
 * tractable route is search, not algebra. Two options:
 *
 *   1. Dictionary/pattern brute force (this tool, --mode brute):
 *      iterate candidates of the form "T03-%08d" (10^8 keyspace). Hits exist
 *      whenever the operator planted one of them; exit 2 reported by a miss.
 *
 *   2. Random-prefix preimage search (this tool, --mode preimage):
 *      pick random 16-hex-char keys, hash, compare. This searches the whole
 *      2^64 space at one trial per hash, and converges only with ~2^128 work,
 *      so it is the honest demonstration that a clean 128-bit truncation is
 *      not invertible. Use it to time the search; it will not finish.
 *
 * The tool never modifies the crackme's logic. It re-implements the exact
 * same function (sha256(key_bytes || SALT)[..16] vs MAGIC bytes) and then
 * invariant #3 (differential test) proves the two implementations agree.
 *
 * Usage:
 *   ./bypass_t03                         default: brute 1..10^8, print hit
 *   ./bypass_t03 --mode brute --start 0 --end 100000000
 *   ./bypass_t03 --mode preimage --seconds 30    (demonstrates no hit)
 *   --emit-key KEY                       only print the verdict for a key
 */
#define _POSIX_C_SOURCE 199309L
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <time.h>

/* --- constants copied verbatim from crackme_t03.c ----------------------- */
static const char SALT[]  = "T03_SALT_7c1e9a2b";
static const uint8_t MAGIC[16] = {
    0xc5, 0x82, 0xd2, 0x0b, 0xd1, 0x76, 0xb3, 0x70,
    0x0b, 0x6a, 0x19, 0xb0, 0x89, 0x86, 0xce, 0xc2
};

static const uint32_t K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};
#define ROTR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))
#define CH(x, y, z)  ((x & y) ^ (~x & z))
#define MAJ(x, y, z) ((x & y) ^ (x & z) ^ (y & z))
#define BSIG0(x) (ROTR(x, 2)  ^ ROTR(x, 13) ^ ROTR(x, 22))
#define BSIG1(x) (ROTR(x, 6)  ^ ROTR(x, 11) ^ ROTR(x, 25))
#define SSIG0(x) (ROTR(x, 7)  ^ ROTR(x, 18) ^ ((x) >> 3))
#define SSIG1(x) (ROTR(x, 17) ^ ROTR(x, 19) ^ ((x) >> 10))

/* same single-block SHA-256 as the target */
static void sha256_msg(const uint8_t *msg, size_t len, uint8_t out[32])
{
    uint32_t h[8] = {
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
    };
    uint8_t buf[64];
    size_t padded = (len + 1 + 8 + 63) / 64 * 64;
    if (padded > sizeof(buf)) { memset(out, 0, 32); return; }
    memset(buf, 0, padded);
    memcpy(buf, msg, len);
    buf[len] = 0x80;
    uint64_t bits = (uint64_t)len * 8;
    for (int i = 0; i < 8; i++) buf[padded - 1 - i] = (uint8_t)(bits >> (8 * i));

    uint32_t w[64], a, b, c, d, e, f, g, hh, t1, t2;
    for (size_t blk = 0; blk < padded / 64; blk++) {
        for (int i = 0; i < 16; i++)
            w[i] = (uint32_t)buf[blk * 64 + i * 4] << 24 |
                   (uint32_t)buf[blk * 64 + i * 4 + 1] << 16 |
                   (uint32_t)buf[blk * 64 + i * 4 + 2] << 8 |
                   (uint32_t)buf[blk * 64 + i * 4 + 3];
        for (int i = 16; i < 64; i++)
            w[i] = SSIG1(w[i - 2]) + w[i - 7] + SSIG0(w[i - 15]) + w[i - 16];
        a = h[0]; b = h[1]; c = h[2]; d = h[3];
        e = h[4]; f = h[5]; g = h[6]; hh = h[7];
        for (int i = 0; i < 64; i++) {
            t1 = hh + BSIG1(e) + CH(e, f, g) + K[i] + w[i];
            t2 = BSIG0(a) + MAJ(a, b, c);
            hh = g; g = f; f = e; e = d + t1;
            d = c; c = b; b = a; a = t1 + t2;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d;
        h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    }
    for (int i = 0; i < 8; i++) {
        out[i * 4]     = (uint8_t)(h[i] >> 24);
        out[i * 4 + 1] = (uint8_t)(h[i] >> 16);
        out[i * 4 + 2] = (uint8_t)(h[i] >> 8);
        out[i * 4 + 3] = (uint8_t)(h[i]);
    }
}

static int verify_key(const char *key)
{
    uint8_t buf[64], digest[32];
    size_t klen = strlen(key), slen = strlen(SALT);
    if (klen + slen > 55) return 0;
    memcpy(buf, key, klen);
    memcpy(buf + klen, SALT, slen);
    sha256_msg(buf, klen + slen, digest);
    return memcmp(digest, MAGIC, 16) == 0;
}

/* returns bytes consumed */
static size_t format_candidate(char *out, size_t outsz, long long n)
{
    /* "T03-%08lld" */
    int len = snprintf(out, outsz, "T03-%08lld", n);
    return (len > 0 && (size_t)len < outsz) ? (size_t)len : 0;
}

static double now_sec(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

int main(int argc, char **argv)
{
    const char *mode = "brute";
    long long start = 0, end = 100000000LL;   /* 10^8 pattern keyspace */
    double secs = 30.0;
    const char *emit = NULL;

    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--mode") && i + 1 < argc) mode = argv[++i];
        else if (!strcmp(argv[i], "--start") && i + 1 < argc) start = atoll(argv[++i]);
        else if (!strcmp(argv[i], "--end") && i + 1 < argc) end = atoll(argv[++i]);
        else if (!strcmp(argv[i], "--seconds") && i + 1 < argc) secs = atof(argv[++i]);
        else if (!strcmp(argv[i], "--emit-key") && i + 1 < argc) emit = argv[++i];
    }

    if (emit) {
        int ok = verify_key(emit);
        printf("[*] key = \"%s\" -> %s\n", emit, ok ? "MATCH" : "no match");
        return ok ? 0 : 1;
    }

    if (!strcmp(mode, "preimage")) {
        /* honest demonstration: random search over 16-hex keys */
        char key[32];
        long long tries = 0;
        double t0 = now_sec(), t = t0;
        printf("[*] mode=preimage: random 64-bit keys, %.0fs budget\n", secs);
        while ((t - t0) < secs) {
            for (int r = 0; r < 1000; r++) {
                for (int i = 0; i < 16; i++)
                    key[i] = "0123456789abcdef"[(rand() >> (i % 15)) & 15];
                key[16] = '\0';
                uint8_t buf[64], dig[32];
                size_t klen = 16, slen = strlen(SALT);
                memcpy(buf, key, klen);
                memcpy(buf + klen, SALT, slen);
                sha256_msg(buf, klen + slen, dig);
                if (!memcmp(dig, MAGIC, 16)) {
                    printf("[+] HIT after %lld tries: %s\n", tries, key);
                    return 0;
                }
                tries++;
            }
            t = now_sec();
        }
        double rate = (double)tries / (t - t0);
        printf("[-] no hit in %lld tries (%.2fM hash/s); expected ~3.4e38 trials for a 128-bit target\n",
               tries, rate / 1e6);
        return 2;
    }

    /* mode=brute: sequential pattern keys */
    printf("[*] mode=brute: \"T03-%%08lld\" over [%lld, %lld)\n", start, end);
    char key[32];
    double t0 = now_sec(), t = t0;
    long long n;
    for (n = start; n < end; n++) {
        size_t len = format_candidate(key, sizeof(key), n);
        if (len && verify_key(key)) {
            printf("[+] MATCH after %lld keys in %.2fs: %s\n", n - start + 1, now_sec() - t0, key);
            return 0;
        }
        if ((n - start) % 5000000 == 0) {
            t = now_sec();
            if (t - t0 > 1.0) {
                double rate = (n - start + 1) / (t - t0);
                printf("    %lld keys, %.2fM/s, ETA %.0fs\n",
                       n - start, rate / 1e6, (double)(end - n) / rate);
            }
        }
    }
    printf("[-] exhausted %lld keys in %.2fs without a match\n", end - start, now_sec() - t0);
    return 2;
}
