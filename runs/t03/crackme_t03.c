/*
 * crackme_t03.c -- practice target (authorized lab sample)
 *
 * Contract:
 *   int checksum(const char *key)         == 1 iff SHA256(key || SALT)[0..15] == MAGIC
 *   int license_check(const char *key)    entry point used by the CLI and the bypass
 *
 * Self-contained SHA-256 (FIPS 180-4). No libssl dependency, so the file
 * compiles on any box with a C compiler.
 *
 * Usage:
 *   ./crackme                  prompt for a key on stdin
 *   ./crackme "KEY"            check KEY given as argv[1]
 *   echo KEY | ./crackme       same, via pipe
 * Exit code: 0 = LICENSED, 1 = DENIED.
 */
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <ctype.h>

/* --- lab parameters ------------------------------------------------------ */
static const char SALT[]  = "T03_SALT_7c1e9a2b";
static const uint8_t MAGIC[16] = {
    0xc5, 0x82, 0xd2, 0x0b, 0xd1, 0x76, 0xb3, 0x70,
    0x0b, 0x6a, 0x19, 0xb0, 0x89, 0x86, 0xce, 0xc2
};

/* --- SHA-256 ------------------------------------------------------------- */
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

static void sha256(const uint8_t *msg, size_t len, uint8_t out[32])
{
    uint32_t h[8] = {
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
    };
    /* single-block message pad: len + salt stays well under 55 bytes here */
    uint8_t buf[64];
    size_t padded = (len + 1 + 8 + 63) / 64 * 64;
    if (padded > sizeof(buf)) return;            /* reject >55-byte input */
    memset(buf, 0, padded);
    memcpy(buf, msg, len);
    buf[len] = 0x80;
    uint64_t bits = (uint64_t)len * 8;
    for (int i = 0; i < 8; i++) buf[padded - 1 - i] = (uint8_t)(bits >> (8 * i));

    uint32_t w[64];
    uint32_t a, b, c, d, e, f, g, hh, t1, t2;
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

/* --- the check ----------------------------------------------------------- */
int checksum(const char *key)
{
    uint8_t buf[64];
    uint8_t digest[32];
    size_t klen = strlen(key);
    size_t slen = strlen(SALT);
    if (klen + slen > 55) return 0;
    memcpy(buf, key, klen);
    memcpy(buf + klen, SALT, slen);
    sha256(buf, klen + slen, digest);
    return memcmp(digest, MAGIC, 16) == 0;
}

int license_check(const char *key)
{
    return checksum(key);
}

/* --- CLI ----------------------------------------------------------------- */
/* diagnostic: print the raw digest the target computes (test oracle) */
static int debug_digest(const char *key)
{
    uint8_t buf[64];
    uint8_t digest[32];
    size_t klen = strlen(key), slen = strlen(SALT);
    if (klen + slen > 55) return 1;
    memcpy(buf, key, klen);
    memcpy(buf + klen, SALT, slen);
    sha256(buf, klen + slen, digest);
    for (int i = 0; i < 32; i++) printf("%02x", digest[i]);
    printf("\n");
    return 0;
}

int main(int argc, char **argv)
{
    char key[256];

    if (argc > 2 && !strcmp(argv[1], "--digest")) return debug_digest(argv[2]);

    printf("=== t03 crackme ===\n");
    printf("[*] SHA256(key + salt)[0..15] must match built-in magic\n");

    if (argc > 1) {
        strncpy(key, argv[1], sizeof(key) - 1);
        key[sizeof(key) - 1] = '\0';
    } else {
        printf("License key: ");
        fflush(stdout);
        if (!fgets(key, sizeof(key), stdin)) return 1;
        key[strcspn(key, "\r\n")] = '\0';
    }

    printf("[*] key  = \"%s\"\n", key);
    printf("[*] hashing ...\n");

    if (license_check(key)) {
        printf("[+] ACCESS GRANTED -- valid license\n");
        return 0;
    }
    printf("[-] ACCESS DENIED -- invalid license\n");
    return 1;
}
