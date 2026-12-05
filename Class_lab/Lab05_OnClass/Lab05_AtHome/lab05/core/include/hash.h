#ifndef LAB05_HASH_H
#define LAB05_HASH_H

#include <stddef.h>
#include <stdint.h>

#ifdef _WIN32
    #ifdef HASH_BUILDING_DLL
        #define HASH_API __declspec(dllexport)
    #else
        #define HASH_API __declspec(dllimport)
    #endif
#else
    #if defined(__GNUC__) || defined(__clang__)
        #define HASH_API __attribute__((visibility("default")))
    #else
        #define HASH_API
    #endif
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* Status codes returned by hash_* functions */
#define HASH_OK                0
#define HASH_ERR_INVALID_ARG  -1
#define HASH_ERR_UNKNOWN_ALG  -2
#define HASH_ERR_IO           -3
#define HASH_ERR_OPENSSL      -4
#define HASH_ERR_BUF_SMALL    -5

/* Maximum fixed digest size (SHA-512 = 64 bytes) */
#define HASH_MAX_FIXED_DIGEST 64

typedef struct hash_ctx hash_ctx_t;

/**
 * Return the runtime OpenSSL version string.
 */
HASH_API const char *hash_openssl_version(void);

/**
 * Return a human-readable error message for a HASH_ERR_* code.
 */
HASH_API const char *hash_strerror(int err);

/**
 * Query whether an algorithm is supported, its default output size in bytes,
 * and whether it is an extendable-output function (XOF, e.g., SHAKE128/256).
 * Returns HASH_OK or a negative error code.
 */
HASH_API int hash_alg_info(const char *alg, size_t *default_out_len, int *is_xof);

/**
 * One-shot digest of an in-memory buffer.
 * - requested_out_len == 0 uses the algorithm's default digest length.
 * - For XOF algorithms (SHAKE128, SHAKE256), requested_out_len > 0 sets the output length.
 * - For fixed-size algorithms, requested_out_len > 0 must match the fixed digest length.
 */
HASH_API int hash_digest(
    const char *alg,
    const uint8_t *data,
    size_t data_len,
    uint8_t *out,
    size_t out_cap,
    size_t requested_out_len,
    size_t *actual_out_len
);

/**
 * One-shot streaming digest of a file (64 KiB read buffer).
 */
HASH_API int hash_digest_file(
    const char *alg,
    const char *filepath,
    uint8_t *out,
    size_t out_cap,
    size_t requested_out_len,
    size_t *actual_out_len
);

/**
 * Context API: caches EVP_MD and EVP_MD_CTX across updates and messages
 * without calling EVP_MD_fetch on every operation.
 */
HASH_API hash_ctx_t *hash_ctx_new(const char *alg);

/**
 * Feed data into an initialized hash context.
 */
HASH_API int hash_ctx_update(hash_ctx_t *ctx, const uint8_t *data, size_t data_len);

/**
 * Finalize the current message digest into `out`, then automatically reset
 * the context using the cached EVP_MD so it can be reused for the next message.
 */
HASH_API int hash_ctx_final(
    hash_ctx_t *ctx,
    uint8_t *out,
    size_t out_cap,
    size_t requested_out_len,
    size_t *actual_out_len
);

/**
 * Explicitly reset a context back to its initial state without re-fetching EVP_MD.
 */
HASH_API int hash_ctx_reset(hash_ctx_t *ctx);

/**
 * Free a hash context and its underlying OpenSSL EVP_MD_CTX / EVP_MD.
 */
HASH_API void hash_ctx_free(hash_ctx_t *ctx);

#ifdef __cplusplus
}
#endif

#endif /* LAB05_HASH_H */
