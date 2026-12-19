/*
 * Encrypting and decrypting application data with a key file's DEK, which
 * never leaves the library (hkdfguard_encrypt / hkdfguard_decrypt).
 *
 * The key file is one `hkdfguard wrap` wrote for the service:
 *
 *   sudo hkdfguard provision -sn com.company.orders
 *   head -c 32 /dev/urandom | base64 -w0 | sudo hkdfguard wrap \
 *       -kf /var/lib/hkdfguard/keys/orders/key.bin -sn com.company.orders --dek-stdin -g orders
 *
 * Build (after `cargo build --release` and
 *   `ln -sf libhkdfguard.so ../target/release/libhkdfguard.so.1`,
 *   the library's SONAME; with the packages installed, use
 *   `pkg-config --cflags --libs hkdfguard` instead):
 *   cc -I../include encrypt_decrypt.c -L../target/release -lhkdfguard -o encrypt_decrypt
 *   LD_LIBRARY_PATH=../target/release ./encrypt_decrypt com.company.orders /var/lib/hkdfguard/keys/orders/key.bin
 *
 * The process needs RLIMIT_MEMLOCK room for the library's key pages (see
 * docs/configuration.md, "Encrypt and decrypt sessions").
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "hkdfguard.h"

/* The AAD the .NET, Go, Java, Node and Python ports bind for an encrypted
 * configuration value named "ConnectionStrings:Db": a fixed prefix and the
 * name with ASCII letters upper-cased. Bind the same bytes to read their
 * values, or for them to read yours. */
static const char AAD[] = "HkdfGuard.EncryptedConfiguration:CONNECTIONSTRINGS:DB";

static int round_trip(const char* service, const char* key_file, int algorithm, const char* name) {
    const char* secret = "Server=db.internal;Password=correct horse battery staple";
    const int secret_len = (int)strlen(secret);

    /* A size probe: `out` NULL, capacity 0. Answered from the lengths
     * alone, without reading the key file. HKDFGUARD_AEAD_VALUE_LEN gives
     * the same answer at compile time. */
    int needed = 0;
    int rc = hkdfguard_encrypt(service, key_file, algorithm, (const uint8_t*)AAD, (int)strlen(AAD),
                               (const uint8_t*)secret, secret_len, NULL, &needed);
    if (rc != HKDFGUARD_ERR_BUFFER_TOO_SMALL || needed != HKDFGUARD_AEAD_VALUE_LEN(secret_len) + 1) {
        fprintf(stderr, "%s: size probe: rc %d, %d bytes\n", name, rc, needed);
        return 1;
    }

    /* The value is NUL-terminated base64, safe to store anywhere: it is
     * ciphertext. A port stores it as "enc::v<n>::" + value; the prefix is
     * the caller's to add and to strip. */
    char* value = malloc((size_t)needed);
    if (value == NULL) {
        return 1;
    }
    int value_len = needed;
    rc = hkdfguard_encrypt(service, key_file, algorithm, (const uint8_t*)AAD, (int)strlen(AAD),
                           (const uint8_t*)secret, secret_len, value, &value_len);
    if (rc != HKDFGUARD_OK) {
        fprintf(stderr, "%s: encrypt failed: %d\n", name, rc);
        free(value);
        return 1;
    }
    printf("%s: %s\n", name, value);

    /* The plaintext is the decoded value less the 12-byte nonce and 16-byte
     * tag; the value's length bounds it. */
    uint8_t plain[256];
    int plain_len = sizeof(plain);
    rc = hkdfguard_decrypt(service, key_file, algorithm, (const uint8_t*)AAD, (int)strlen(AAD),
                           value, value_len, plain, &plain_len);
    if (rc != HKDFGUARD_OK || plain_len != secret_len || memcmp(plain, secret, (size_t)secret_len) != 0) {
        fprintf(stderr, "%s: decrypt failed: %d\n", name, rc);
        free(value);
        return 1;
    }

    /* Another AAD (here: another secret's name) fails authentication, and
     * the output buffer comes back zeroed. So does the other algorithm. */
    const char* other = "HkdfGuard.EncryptedConfiguration:CONNECTIONSTRINGS:OTHER";
    plain_len = sizeof(plain);
    rc = hkdfguard_decrypt(service, key_file, algorithm, (const uint8_t*)other, (int)strlen(other),
                           value, value_len, plain, &plain_len);
    if (rc != HKDFGUARD_ERR_CIPHERTEXT_AUTH_FAILED) {
        fprintf(stderr, "%s: decrypt under another AAD returned %d\n", name, rc);
        free(value);
        return 1;
    }

    explicit_bzero(plain, sizeof(plain)); /* the plaintext is yours to wipe */
    free(value);
    return 0;
}

int main(int argc, char** argv) {
    if (argc != 3) {
        fprintf(stderr, "usage: %s <service> <key file>\n", argv[0]);
        return 2;
    }
    const char* service = argv[1];
    const char* key_file = argv[2];

    /* Recommended for any process holding keys: no core dumps, no
     * same-user debugger. */
    if (hkdfguard_harden_process() != HKDFGUARD_OK) {
        fprintf(stderr, "could not harden the process\n");
        return 1;
    }

    /* The first call reads the key file and reveals its DEK into locked
     * memory; the rest reuse it. Nothing to open or close. */
    if (round_trip(service, key_file, HKDFGUARD_AEAD_AES_256_GCM, "aesgcm256") != 0
        || round_trip(service, key_file, HKDFGUARD_AEAD_CHACHA20_POLY1305, "chachapoly") != 0) {
        return 1;
    }
    printf("round trips OK\n");
    return 0;
}
