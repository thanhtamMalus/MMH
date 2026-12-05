#include "hash.h"

#include <openssl/crypto.h>
#include <openssl/evp.h>

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <new>
#include <string>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif

struct hash_ctx {
    EVP_MD *md = nullptr;
    EVP_MD_CTX *evp_ctx = nullptr;
    size_t default_len = 0;
    bool is_xof = false;
};

namespace {

constexpr size_t kFileBufferSize = 64 * 1024; /* 64 KiB streaming buffer */

std::string normalize_alg_name(const char *alg) {
    if (!alg || *alg == '\0') {
        return "";
    }
    std::string s(alg);
    for (char &ch : s) {
        ch = static_cast<char>(std::toupper(static_cast<unsigned char>(ch)));
    }

    if (s == "MD5") return "MD5";
    if (s == "SHA1" || s == "SHA-1") return "SHA1";

    if (s == "SHA224" || s == "SHA-224") return "SHA224";
    if (s == "SHA256" || s == "SHA-256") return "SHA256";
    if (s == "SHA384" || s == "SHA-384") return "SHA384";
    if (s == "SHA512" || s == "SHA-512") return "SHA512";
    if (s == "SHA512-256" || s == "SHA512/256" || s == "SHA-512/256" ||
        s == "SHA-512-256" || s == "SHA512_256") {
        return "SHA512-256";
    }

    if (s == "SHA3-224" || s == "SHA3_224") return "SHA3-224";
    if (s == "SHA3-256" || s == "SHA3_256") return "SHA3-256";
    if (s == "SHA3-384" || s == "SHA3_384") return "SHA3-384";
    if (s == "SHA3-512" || s == "SHA3_512") return "SHA3-512";

    if (s == "SHAKE128" || s == "SHAKE-128" || s == "SHAKE_128") return "SHAKE128";
    if (s == "SHAKE256" || s == "SHAKE-256" || s == "SHAKE_256") return "SHAKE256";

    return "";
}

bool fetch_md_details(const char *alg, EVP_MD **out_md, size_t *out_default_len, bool *out_is_xof) {
    std::string canonical = normalize_alg_name(alg);
    if (canonical.empty()) {
        return false;
    }

    EVP_MD *md = EVP_MD_fetch(nullptr, canonical.c_str(), nullptr);
    if (!md) {
        return false;
    }

    bool is_xof = (EVP_MD_get_flags(md) & EVP_MD_FLAG_XOF) != 0;
    size_t default_len = 0;
    if (is_xof) {
        default_len = (canonical == "SHAKE128") ? 16 : 32;
    } else {
        int sz = EVP_MD_get_size(md);
        if (sz <= 0) {
            EVP_MD_free(md);
            return false;
        }
        default_len = static_cast<size_t>(sz);
    }

    *out_md = md;
    *out_default_len = default_len;
    *out_is_xof = is_xof;
    return true;
}

FILE *open_binary_file(const char *filepath) {
    if (!filepath || *filepath == '\0') {
        return nullptr;
    }
#ifdef _WIN32
    int needed = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, filepath, -1, nullptr, 0);
    if (needed > 0) {
        std::wstring wide_path(static_cast<size_t>(needed), L'\0');
        if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, filepath, -1, &wide_path[0], needed) > 0) {
            FILE *fp = _wfopen(wide_path.c_str(), L"rb");
            if (fp) {
                return fp;
            }
        }
    }
#endif
    return std::fopen(filepath, "rb");
}

int finalize_ctx_internal(
    hash_ctx_t *ctx,
    uint8_t *out,
    size_t out_cap,
    size_t requested_out_len,
    size_t *actual_out_len,
    bool reset_after
) {
    if (!ctx || !ctx->evp_ctx || !ctx->md || !out) {
        return HASH_ERR_INVALID_ARG;
    }

    size_t target_len = (requested_out_len == 0) ? ctx->default_len : requested_out_len;
    if (!ctx->is_xof && requested_out_len != 0 && requested_out_len != ctx->default_len) {
        return HASH_ERR_INVALID_ARG;
    }
    if (target_len == 0) {
        return HASH_ERR_INVALID_ARG;
    }
    if (out_cap < target_len) {
        return HASH_ERR_BUF_SMALL;
    }

    int ok = 0;
    if (ctx->is_xof) {
        ok = EVP_DigestFinalXOF(ctx->evp_ctx, out, target_len);
    } else {
        unsigned int dlen = 0;
        ok = EVP_DigestFinal_ex(ctx->evp_ctx, out, &dlen);
        if (ok == 1) {
            target_len = static_cast<size_t>(dlen);
        }
    }

    if (ok != 1) {
        return HASH_ERR_OPENSSL;
    }

    if (actual_out_len) {
        *actual_out_len = target_len;
    }

    if (reset_after) {
        /* Reuse already-attached EVP_MD and provider context in OpenSSL 3 */
        if (EVP_DigestInit_ex2(ctx->evp_ctx, nullptr, nullptr) != 1) {
            return HASH_ERR_OPENSSL;
        }
    }

    return HASH_OK;
}

} /* namespace */

extern "C" {

HASH_API const char *hash_openssl_version(void) {
    return OpenSSL_version(OPENSSL_VERSION);
}

HASH_API const char *hash_strerror(int err) {
    switch (err) {
        case HASH_OK:
            return "Success";
        case HASH_ERR_INVALID_ARG:
            return "Invalid argument or unsupported output length";
        case HASH_ERR_UNKNOWN_ALG:
            return "Unknown or unsupported hash algorithm";
        case HASH_ERR_IO:
            return "File I/O error";
        case HASH_ERR_OPENSSL:
            return "OpenSSL EVP operation failed";
        case HASH_ERR_BUF_SMALL:
            return "Output buffer is too small";
        default:
            return "Unknown error";
    }
}

HASH_API int hash_alg_info(const char *alg, size_t *default_out_len, int *is_xof) {
    EVP_MD *md = nullptr;
    size_t def_len = 0;
    bool xof = false;
    if (!fetch_md_details(alg, &md, &def_len, &xof)) {
        return HASH_ERR_UNKNOWN_ALG;
    }
    EVP_MD_free(md);

    if (default_out_len) {
        *default_out_len = def_len;
    }
    if (is_xof) {
        *is_xof = xof ? 1 : 0;
    }
    return HASH_OK;
}

HASH_API hash_ctx_t *hash_ctx_new(const char *alg) {
    EVP_MD *md = nullptr;
    size_t def_len = 0;
    bool is_xof = false;
    if (!fetch_md_details(alg, &md, &def_len, &is_xof)) {
        return nullptr;
    }

    EVP_MD_CTX *evp_ctx = EVP_MD_CTX_new();
    if (!evp_ctx) {
        EVP_MD_free(md);
        return nullptr;
    }

    if (EVP_DigestInit_ex(evp_ctx, md, nullptr) != 1) {
        EVP_MD_CTX_free(evp_ctx);
        EVP_MD_free(md);
        return nullptr;
    }

    hash_ctx_t *ctx = new (std::nothrow) hash_ctx_t();
    if (!ctx) {
        EVP_MD_CTX_free(evp_ctx);
        EVP_MD_free(md);
        return nullptr;
    }

    ctx->md = md;
    ctx->evp_ctx = evp_ctx;
    ctx->default_len = def_len;
    ctx->is_xof = is_xof;
    return ctx;
}

HASH_API int hash_ctx_update(hash_ctx_t *ctx, const uint8_t *data, size_t data_len) {
    if (!ctx || !ctx->evp_ctx) {
        return HASH_ERR_INVALID_ARG;
    }
    if (data_len > 0 && !data) {
        return HASH_ERR_INVALID_ARG;
    }
    if (data_len == 0) {
        return HASH_OK;
    }
    if (EVP_DigestUpdate(ctx->evp_ctx, data, data_len) != 1) {
        return HASH_ERR_OPENSSL;
    }
    return HASH_OK;
}

HASH_API int hash_ctx_final(
    hash_ctx_t *ctx,
    uint8_t *out,
    size_t out_cap,
    size_t requested_out_len,
    size_t *actual_out_len
) {
    return finalize_ctx_internal(ctx, out, out_cap, requested_out_len, actual_out_len, true);
}

HASH_API int hash_ctx_reset(hash_ctx_t *ctx) {
    if (!ctx || !ctx->evp_ctx || !ctx->md) {
        return HASH_ERR_INVALID_ARG;
    }
    if (EVP_DigestInit_ex2(ctx->evp_ctx, nullptr, nullptr) != 1) {
        return HASH_ERR_OPENSSL;
    }
    return HASH_OK;
}

HASH_API void hash_ctx_free(hash_ctx_t *ctx) {
    if (!ctx) {
        return;
    }
    if (ctx->evp_ctx) {
        EVP_MD_CTX_free(ctx->evp_ctx);
    }
    if (ctx->md) {
        EVP_MD_free(ctx->md);
    }
    delete ctx;
}

HASH_API int hash_digest(
    const char *alg,
    const uint8_t *data,
    size_t data_len,
    uint8_t *out,
    size_t out_cap,
    size_t requested_out_len,
    size_t *actual_out_len
) {
    if (!alg || !out || (data_len > 0 && !data)) {
        return HASH_ERR_INVALID_ARG;
    }

    hash_ctx_t *ctx = hash_ctx_new(alg);
    if (!ctx) {
        return HASH_ERR_UNKNOWN_ALG;
    }

    int rc = hash_ctx_update(ctx, data, data_len);
    if (rc == HASH_OK) {
        rc = finalize_ctx_internal(ctx, out, out_cap, requested_out_len, actual_out_len, false);
    }
    hash_ctx_free(ctx);
    return rc;
}

HASH_API int hash_digest_file(
    const char *alg,
    const char *filepath,
    uint8_t *out,
    size_t out_cap,
    size_t requested_out_len,
    size_t *actual_out_len
) {
    if (!alg || !filepath || !out) {
        return HASH_ERR_INVALID_ARG;
    }

    hash_ctx_t *ctx = hash_ctx_new(alg);
    if (!ctx) {
        return HASH_ERR_UNKNOWN_ALG;
    }

    FILE *fp = open_binary_file(filepath);
    if (!fp) {
        hash_ctx_free(ctx);
        return HASH_ERR_IO;
    }

    std::vector<uint8_t> buf(kFileBufferSize);
    int rc = HASH_OK;
    while (true) {
        size_t n = std::fread(buf.data(), 1, buf.size(), fp);
        if (n > 0) {
            rc = hash_ctx_update(ctx, buf.data(), n);
            if (rc != HASH_OK) {
                break;
            }
        }
        if (n < buf.size()) {
            if (std::ferror(fp)) {
                rc = HASH_ERR_IO;
            }
            break;
        }
    }

    std::fclose(fp);

    if (rc == HASH_OK) {
        rc = finalize_ctx_internal(ctx, out, out_cap, requested_out_len, actual_out_len, false);
    }
    hash_ctx_free(ctx);
    return rc;
}

} /* extern "C" */
