/*
 * Encrypting and decrypting application data with a wrapped key the
 * application holds in memory, in place of a key file
 * (hkdfguard_encrypt_wrapped / hkdfguard_decrypt_wrapped /
 * hkdfguard_wrapped_key_release): generate a payload, encrypt, decrypt,
 * rotate to a new payload while the old one still decrypts, release.
 *
 * The service needs a KEK, as for any wrap:
 *
 *   sudo hkdfguard provision -sn com.company.orders
 *
 * Build (after `cargo build --release` and
 *   `ln -sf libhkdfguard.so ../target/release/libhkdfguard.so.1`,
 *   the library's SONAME; with the packages installed, use
 *   `pkg-config --cflags --libs hkdfguard` instead):
 *   cc -I../include wrapped_key.c -L../target/release -lhkdfguard -o wrapped_key
 *   LD_LIBRARY_PATH=../target/release ./wrapped_key com.company.orders
 *
 * The process needs RLIMIT_MEMLOCK room for the library's key pages (see
 * docs/configuration.md, "Encrypt and decrypt sessions").
 *
 * The payload is the key. It isn't secret -- it opens only through the
 * service's KEK, on this host -- but whoever keeps a copy can decrypt for
 * as long as the KEK exists. Keep it only in memory and the data lives as
 * long as the process; store it and the data is recoverable for as long as
 * both the copy and the KEK exist.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "hkdfguard.h"

/* A wrapped key: the payload bytes, which are the handle the calls take. */
struct wrapped_key {
    uint8_t payload[HKDFGUARD_WRAPPED_MAX_LEN];
    int len;
};

/* A new DEK, generated and wrapped by the library: it never exists outside
 * the library in plaintext. */
static int generate(const char* service, struct wrapped_key* key) {
    key->len = (int)sizeof(key->payload);
    int rc = hkdfguard_generate_and_wrap_dek(service, key->payload, &key->len);
    if (rc != HKDFGUARD_OK) {
        fprintf(stderr, "generate failed: %d (no KEK? run hkdfguard provision)\n", rc);
    }
    return rc;
}

/* Encrypts `text` with `key`; the value is NUL-terminated base64 in a
 * buffer the caller frees. */
static char* encrypt_with(const char* service, const struct wrapped_key* key, const char* text) {
    const int text_len = (int)strlen(text);
    int value_len = HKDFGUARD_AEAD_VALUE_LEN(text_len) + 1;
    char* value = malloc((size_t)value_len);
    if (value == NULL) {
        return NULL;
    }
    int rc = hkdfguard_encrypt_wrapped(service, key->payload, key->len, HKDFGUARD_AEAD_AES_256_GCM, NULL, 0,
                                       (const uint8_t*)text, text_len, value, &value_len);
    if (rc != HKDFGUARD_OK) {
        /* HKDFGUARD_ERR_ENCRYPTION_LIMIT_REACHED or
         * HKDFGUARD_ERR_KEY_ROTATION_REQUIRED: generate a new payload. */
        fprintf(stderr, "encrypt failed: %d\n", rc);
        free(value);
        return NULL;
    }
    return value;
}

/* Decrypts `value` with `key` and checks it is `expected`. */
static int decrypt_with(const char* service, const struct wrapped_key* key, const char* value, const char* expected) {
    uint8_t plain[256];
    int plain_len = sizeof(plain);
    int rc = hkdfguard_decrypt_wrapped(service, key->payload, key->len, HKDFGUARD_AEAD_AES_256_GCM, NULL, 0, value,
                                       (int)strlen(value), plain, &plain_len);
    int ok = rc == HKDFGUARD_OK && plain_len == (int)strlen(expected) && memcmp(plain, expected, (size_t)plain_len) == 0;
    explicit_bzero(plain, sizeof(plain)); /* the plaintext is yours to wipe */
    if (!ok) {
        fprintf(stderr, "decrypt failed: %d\n", rc);
        return 1;
    }
    return 0;
}

int main(int argc, char** argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: %s <service>\n", argv[0]);
        return 2;
    }
    const char* service = argv[1];

    /* Recommended for any process holding keys: no core dumps, no
     * same-user debugger. */
    if (hkdfguard_harden_process() != HKDFGUARD_OK) {
        fprintf(stderr, "could not harden the process\n");
        return 1;
    }

    /* 1. A payload. The first encrypt or decrypt with it reveals its DEK
     * into locked memory (a session); later calls with the same bytes, from
     * this process and identity, reuse it. */
    struct wrapped_key current;
    if (generate(service, &current) != HKDFGUARD_OK) {
        return 1;
    }
    char* old_value = encrypt_with(service, &current, "written before the rotation");
    if (old_value == NULL || decrypt_with(service, &current, old_value, "written before the rotation") != 0) {
        return 1;
    }
    printf("encrypted and decrypted with payload 1: %s\n", old_value);

    /* 2. Rotation is the caller's: a new payload for new data. The old one
     * is kept for as long as its values must be readable. */
    struct wrapped_key previous = current;
    if (generate(service, &current) != HKDFGUARD_OK) {
        return 1;
    }
    char* new_value = encrypt_with(service, &current, "written after the rotation");
    if (new_value == NULL || decrypt_with(service, &current, new_value, "written after the rotation") != 0
        || decrypt_with(service, &previous, old_value, "written before the rotation") != 0) {
        return 1;
    }
    printf("rotated: payload 2 encrypts, payload 1 still decrypts\n");

    /* A value decrypts only with the payload it was encrypted with. */
    uint8_t plain[256];
    int plain_len = sizeof(plain);
    int rc = hkdfguard_decrypt_wrapped(service, current.payload, current.len, HKDFGUARD_AEAD_AES_256_GCM, NULL, 0,
                                       old_value, (int)strlen(old_value), plain, &plain_len);
    if (rc != HKDFGUARD_ERR_CIPHERTEXT_AUTH_FAILED) {
        fprintf(stderr, "decrypting with the wrong payload returned %d\n", rc);
        return 1;
    }

    /* 3. Once no value needs the old payload: release its session (its keys
     * are wiped now, not at the idle timeout) and forget the bytes. That
     * ends this process's copy of the key; a stored copy would still open. */
    if (hkdfguard_wrapped_key_release(service, previous.payload, previous.len) != HKDFGUARD_OK) {
        return 1;
    }
    explicit_bzero(&previous, sizeof(previous));
    hkdfguard_wrapped_key_release(service, current.payload, current.len);
    explicit_bzero(&current, sizeof(current));
    free(old_value);
    free(new_value);
    printf("released; round trips OK\n");
    return 0;
}
