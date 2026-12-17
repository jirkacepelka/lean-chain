/*
 * c/crypto_ffi.c
 * Audited cryptography FFI bridge for LeanChain ($LEAN) linking directly to libsodium.
 * Declares the exact libsodium C ABI prototypes so it compiles cleanly with Lean's
 * bundled clang without requiring external libc headers.
 */
#include <lean/lean.h>
#include <stdint.h>
#include <stddef.h>

/* Exact libsodium 1.0.20 C ABI constants & prototypes */
#define SODIUM_SIGN_PUBLICKEYBYTES 32U
#define SODIUM_SIGN_SECRETKEYBYTES 64U
#define SODIUM_SIGN_SEEDBYTES      32U
#define SODIUM_SIGN_BYTES          64U
#define SODIUM_BOX_PUBLICKEYBYTES  32U
#define SODIUM_BOX_SECRETKEYBYTES  32U
#define SODIUM_BOX_SEEDBYTES       32U
#define SODIUM_BOX_SEALBYTES       48U

extern int  sodium_init(void);
extern void sodium_memzero(void * const pnt, const size_t len);
extern void randombytes_buf(void * const buf, const size_t size);
extern int  crypto_generichash(unsigned char *out, size_t outlen,
                               const unsigned char *in, unsigned long long inlen,
                               const unsigned char *key, size_t keylen);
extern int  crypto_sign_keypair(unsigned char *pk, unsigned char *sk);
extern int  crypto_sign_seed_keypair(unsigned char *pk, unsigned char *sk,
                                     const unsigned char *seed);
extern int  crypto_sign_detached(unsigned char *sig, unsigned long long *siglen_p,
                                 const unsigned char *m, unsigned long long mlen,
                                 const unsigned char *sk);
extern int  crypto_sign_verify_detached(const unsigned char *sig,
                                        const unsigned char *m, unsigned long long mlen,
                                        const unsigned char *pk);
extern int  crypto_box_seed_keypair(unsigned char *pk, unsigned char *sk,
                                    const unsigned char *seed);
extern int  crypto_box_seal(unsigned char *c, const unsigned char *m,
                            unsigned long long mlen, const unsigned char *pk);
extern int  crypto_box_seal_open(unsigned char *m, const unsigned char *c,
                                 unsigned long long clen,
                                 const unsigned char *pk, const unsigned char *sk);

static void copy_bytes(uint8_t *dst, const uint8_t *src, size_t n) {
    for (size_t i = 0; i < n; i++) dst[i] = src[i];
}

static void zero_bytes(uint8_t *dst, size_t n) {
    for (size_t i = 0; i < n; i++) dst[i] = 0;
}

static void ensure_sodium_init(void) {
    static int initialized = 0;
    if (!initialized) {
        if (sodium_init() >= 0) {
            initialized = 1;
        }
    }
}

static lean_obj_res make_byte_array(const uint8_t *buf, size_t len) {
    lean_obj_res arr = lean_alloc_sarray(1, len, len);
    if (len > 0 && buf != NULL) {
        copy_bytes(lean_sarray_cptr(arr), buf, len);
    }
    return arr;
}

LEAN_EXPORT lean_obj_res lean_sodium_init(lean_obj_arg world) {
    (void)world;
    ensure_sodium_init();
    return lean_io_result_mk_ok(lean_box(0));
}

LEAN_EXPORT lean_obj_res lean_blake2b_256(b_lean_obj_arg msg) {
    ensure_sodium_init();
    uint8_t out[32];
    const uint8_t *data = lean_sarray_cptr(msg);
    size_t len = lean_sarray_size(msg);
    crypto_generichash(out, sizeof(out), data, (unsigned long long)len, NULL, 0);
    return make_byte_array(out, sizeof(out));
}

LEAN_EXPORT lean_obj_res lean_ed25519_keypair_from_seed(b_lean_obj_arg seed) {
    ensure_sodium_init();
    uint8_t seed_buf[SODIUM_SIGN_SEEDBYTES];
    zero_bytes(seed_buf, sizeof(seed_buf));
    size_t slen = lean_sarray_size(seed);
    if (slen == SODIUM_SIGN_SEEDBYTES) {
        copy_bytes(seed_buf, lean_sarray_cptr(seed), SODIUM_SIGN_SEEDBYTES);
    } else {
        crypto_generichash(seed_buf, sizeof(seed_buf), lean_sarray_cptr(seed), (unsigned long long)slen, NULL, 0);
    }
    uint8_t out[SODIUM_SIGN_PUBLICKEYBYTES + SODIUM_SIGN_SECRETKEYBYTES];
    crypto_sign_seed_keypair(out, out + SODIUM_SIGN_PUBLICKEYBYTES, seed_buf);
    sodium_memzero(seed_buf, sizeof(seed_buf));
    return make_byte_array(out, sizeof(out));
}

LEAN_EXPORT lean_obj_res lean_ed25519_keypair_random(lean_obj_arg world) {
    (void)world;
    ensure_sodium_init();
    uint8_t out[SODIUM_SIGN_PUBLICKEYBYTES + SODIUM_SIGN_SECRETKEYBYTES];
    crypto_sign_keypair(out, out + SODIUM_SIGN_PUBLICKEYBYTES);
    return lean_io_result_mk_ok(make_byte_array(out, sizeof(out)));
}

LEAN_EXPORT lean_obj_res lean_ed25519_sign(b_lean_obj_arg msg, b_lean_obj_arg sk) {
    ensure_sodium_init();
    uint8_t sig[SODIUM_SIGN_BYTES];
    zero_bytes(sig, sizeof(sig));
    if (lean_sarray_size(sk) == SODIUM_SIGN_SECRETKEYBYTES) {
        unsigned long long siglen = 0;
        crypto_sign_detached(
            sig, &siglen,
            lean_sarray_cptr(msg), (unsigned long long)lean_sarray_size(msg),
            lean_sarray_cptr(sk)
        );
    }
    return make_byte_array(sig, sizeof(sig));
}

LEAN_EXPORT uint8_t lean_ed25519_verify(b_lean_obj_arg sig, b_lean_obj_arg msg, b_lean_obj_arg pk) {
    ensure_sodium_init();
    if (lean_sarray_size(sig) != SODIUM_SIGN_BYTES ||
        lean_sarray_size(pk) != SODIUM_SIGN_PUBLICKEYBYTES) {
        return 0;
    }
    int rc = crypto_sign_verify_detached(
        lean_sarray_cptr(sig),
        lean_sarray_cptr(msg), (unsigned long long)lean_sarray_size(msg),
        lean_sarray_cptr(pk)
    );
    return (rc == 0) ? 1 : 0;
}

LEAN_EXPORT lean_obj_res lean_x25519_keypair_from_seed(b_lean_obj_arg seed) {
    ensure_sodium_init();
    uint8_t seed_buf[SODIUM_BOX_SEEDBYTES];
    size_t slen = lean_sarray_size(seed);
    if (slen == SODIUM_BOX_SEEDBYTES) {
        copy_bytes(seed_buf, lean_sarray_cptr(seed), SODIUM_BOX_SEEDBYTES);
    } else {
        crypto_generichash(seed_buf, sizeof(seed_buf), lean_sarray_cptr(seed), (unsigned long long)slen, NULL, 0);
    }
    uint8_t out[SODIUM_BOX_PUBLICKEYBYTES + SODIUM_BOX_SECRETKEYBYTES];
    crypto_box_seed_keypair(out, out + SODIUM_BOX_PUBLICKEYBYTES, seed_buf);
    sodium_memzero(seed_buf, sizeof(seed_buf));
    return make_byte_array(out, sizeof(out));
}

LEAN_EXPORT lean_obj_res lean_box_seal(b_lean_obj_arg plaintext, b_lean_obj_arg recipient_pk, lean_obj_arg world) {
    (void)world;
    ensure_sodium_init();
    if (lean_sarray_size(recipient_pk) != SODIUM_BOX_PUBLICKEYBYTES) {
        return lean_io_result_mk_ok(make_byte_array(NULL, 0));
    }
    size_t plen = lean_sarray_size(plaintext);
    size_t clen = plen + SODIUM_BOX_SEALBYTES;
    lean_obj_res out = lean_alloc_sarray(1, clen, clen);
    int rc = crypto_box_seal(
        lean_sarray_cptr(out),
        lean_sarray_cptr(plaintext), (unsigned long long)plen,
        lean_sarray_cptr(recipient_pk)
    );
    if (rc != 0) {
        lean_dec_ref(out);
        return lean_io_result_mk_ok(make_byte_array(NULL, 0));
    }
    return lean_io_result_mk_ok(out);
}

LEAN_EXPORT lean_obj_res lean_box_seal_open(b_lean_obj_arg ciphertext, b_lean_obj_arg pk, b_lean_obj_arg sk) {
    ensure_sodium_init();
    size_t clen = lean_sarray_size(ciphertext);
    if (clen < SODIUM_BOX_SEALBYTES ||
        lean_sarray_size(pk) != SODIUM_BOX_PUBLICKEYBYTES ||
        lean_sarray_size(sk) != SODIUM_BOX_SECRETKEYBYTES) {
        return make_byte_array(NULL, 0);
    }
    size_t plen = clen - SODIUM_BOX_SEALBYTES;
    lean_obj_res out = lean_alloc_sarray(1, plen, plen);
    int rc = crypto_box_seal_open(
        lean_sarray_cptr(out),
        lean_sarray_cptr(ciphertext), (unsigned long long)clen,
        lean_sarray_cptr(pk),
        lean_sarray_cptr(sk)
    );
    if (rc != 0) {
        lean_dec_ref(out);
        return make_byte_array(NULL, 0);
    }
    return out;
}

LEAN_EXPORT lean_obj_res lean_random_bytes(size_t len, lean_obj_arg world) {
    (void)world;
    ensure_sodium_init();
    lean_obj_res out = lean_alloc_sarray(1, len, len);
    if (len > 0) {
        randombytes_buf(lean_sarray_cptr(out), len);
    }
    return lean_io_result_mk_ok(out);
}
