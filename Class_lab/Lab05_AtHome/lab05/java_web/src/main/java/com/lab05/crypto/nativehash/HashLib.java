package com.lab05.crypto.nativehash;

import com.sun.jna.Library;
import com.sun.jna.Native;
import com.sun.jna.NativeLibrary;
import com.sun.jna.Pointer;
import com.sun.jna.ptr.IntByReference;
import com.sun.jna.ptr.LongByReference;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

/**
 * JNA interface matching the exact C ABI exported by core/include/hash.h (hash.dll / libhash.so).
 */
public interface HashLib extends Library {

    int HASH_OK = 0;
    int HASH_ERR_INVALID_ARG = -1;
    int HASH_ERR_UNKNOWN_ALG = -2;
    int HASH_ERR_IO = -3;
    int HASH_ERR_OPENSSL = -4;
    int HASH_ERR_BUF_SMALL = -5;

    /**
     * Loads the native "hash" shared library, registering ../build/bin automatically if needed.
     */
    static HashLib load() {
        String jnaPath = System.getProperty("jna.library.path", "");
        if (jnaPath.isBlank()) {
            Path candidate = Paths.get("..", "build", "bin").toAbsolutePath().normalize();
            if (!Files.isDirectory(candidate)) {
                candidate = Paths.get("build", "bin").toAbsolutePath().normalize();
            }
            if (Files.isDirectory(candidate)) {
                NativeLibrary.addSearchPath("hash", candidate.toString());
            }
        }
        return Native.load("hash", HashLib.class);
    }

    String hash_openssl_version();

    String hash_strerror(int err);

    int hash_alg_info(String alg, LongByReference defaultOutLen, IntByReference isXof);

    /**
     * Exact C signature from core/include/hash.h:
     * int hash_digest(const char *alg, const uint8_t *data, size_t data_len,
     *                 uint8_t *out, size_t out_cap, size_t requested_out_len,
     *                 size_t *actual_out_len);
     */
    int hash_digest(
            String alg,
            byte[] data,
            long dataLen,
            byte[] out,
            long outCap,
            long requestedOutLen,
            long[] actualOutLen
    );

    /**
     * Exact C signature from core/include/hash.h:
     * int hash_digest_file(const char *alg, const char *filepath,
     *                      uint8_t *out, size_t out_cap, size_t requested_out_len,
     *                      size_t *actual_out_len);
     */
    int hash_digest_file(
            String alg,
            String filepath,
            byte[] out,
            long outCap,
            long requestedOutLen,
            long[] actualOutLen
    );

    Pointer hash_ctx_new(String alg);

    int hash_ctx_update(Pointer ctx, byte[] data, long dataLen);

    int hash_ctx_final(
            Pointer ctx,
            byte[] out,
            long outCap,
            long requestedOutLen,
            long[] actualOutLen
    );

    int hash_ctx_reset(Pointer ctx);

    void hash_ctx_free(Pointer ctx);
}
