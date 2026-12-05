package com.lab05.crypto.nativehash;

import com.sun.jna.Pointer;
import com.sun.jna.ptr.IntByReference;
import com.sun.jna.ptr.LongByReference;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

/**
 * Thread-safe service wrapper around HashLib (hash.dll) providing one-shot,
 * file-streaming, and reusable-context hashing.
 */
public class NativeHashService {

    public static final List<String> SUPPORTED_ALGORITHMS = Collections.unmodifiableList(Arrays.asList(
            "MD5", "SHA1",
            "SHA224", "SHA256", "SHA384", "SHA512", "SHA512-256",
            "SHA3-224", "SHA3-256", "SHA3-384", "SHA3-512",
            "SHAKE128", "SHAKE256"
    ));

    private static final int DEFAULT_OUT_CAP = 4096;

    private final HashLib lib;
    private final String opensslVersion;

    public NativeHashService() {
        this.lib = HashLib.load();
        this.opensslVersion = this.lib.hash_openssl_version();
    }

    public String getOpensslVersion() {
        return opensslVersion;
    }

    public List<AlgorithmMeta> listAlgorithms() {
        List<AlgorithmMeta> result = new ArrayList<>();
        LongByReference defLen = new LongByReference();
        IntByReference isXof = new IntByReference();
        for (String alg : SUPPORTED_ALGORITHMS) {
            int rc = lib.hash_alg_info(alg, defLen, isXof);
            if (rc == HashLib.HASH_OK) {
                result.add(new AlgorithmMeta(alg, defLen.getValue(), isXof.getValue() != 0));
            }
        }
        return result;
    }

    public AlgorithmMeta getAlgorithmInfo(String alg) {
        LongByReference defLen = new LongByReference();
        IntByReference isXof = new IntByReference();
        int rc = lib.hash_alg_info(alg, defLen, isXof);
        checkResult(rc, alg);
        return new AlgorithmMeta(alg, defLen.getValue(), isXof.getValue() != 0);
    }

    public byte[] digest(String alg, byte[] data, int requestedOutLen) {
        if (requestedOutLen < 0 || requestedOutLen > 1024 * 1024) {
            throw new IllegalArgumentException("requestedOutLen must be between 0 and 1048576");
        }
        byte[] safeInput = (data != null) ? data : new byte[0];
        int cap = Math.max(requestedOutLen, Math.min(DEFAULT_OUT_CAP, Math.max(128, requestedOutLen)));
        byte[] out = new byte[cap];
        long[] actual = new long[1];

        int rc = lib.hash_digest(
                alg,
                safeInput,
                safeInput.length,
                out,
                cap,
                requestedOutLen,
                actual
        );
        checkResult(rc, alg);
        return Arrays.copyOf(out, (int) actual[0]);
    }

    public byte[] digestFile(String alg, Path path, int requestedOutLen) {
        if (requestedOutLen < 0 || requestedOutLen > 1024 * 1024) {
            throw new IllegalArgumentException("requestedOutLen must be between 0 and 1048576");
        }
        int cap = Math.max(requestedOutLen, 128);
        byte[] out = new byte[cap];
        long[] actual = new long[1];

        int rc = lib.hash_digest_file(
                alg,
                path.toAbsolutePath().normalize().toString(),
                out,
                cap,
                requestedOutLen,
                actual
        );
        checkResult(rc, alg + " (" + path + ")");
        return Arrays.copyOf(out, (int) actual[0]);
    }

    public ReusableContext newContext(String alg) {
        Pointer ctx = lib.hash_ctx_new(alg);
        if (ctx == null) {
            throw new IllegalArgumentException("Unsupported or invalid algorithm: " + alg);
        }
        return new ReusableContext(lib, ctx, alg);
    }

    private void checkResult(int rc, String context) {
        if (rc != HashLib.HASH_OK) {
            String err = lib.hash_strerror(rc);
            throw new IllegalArgumentException(err + " [" + context + ", code=" + rc + "]");
        }
    }

    public static String toHex(byte[] bytes) {
        char[] hexChars = new char[bytes.length * 2];
        final char[] alphabet = "0123456789abcdef".toCharArray();
        for (int i = 0; i < bytes.length; i++) {
            int v = bytes[i] & 0xFF;
            hexChars[i * 2] = alphabet[v >>> 4];
            hexChars[i * 2 + 1] = alphabet[v & 0x0F];
        }
        return new String(hexChars);
    }

    public static final class AlgorithmMeta {
        public final String name;
        public final long defaultBytes;
        public final boolean isXof;

        public AlgorithmMeta(String name, long defaultBytes, boolean isXof) {
            this.name = name;
            this.defaultBytes = defaultBytes;
            this.isXof = isXof;
        }
    }

    /**
     * Reusable native EVP context avoiding EVP_MD_fetch overhead in tight attack loops.
     */
    public static final class ReusableContext implements AutoCloseable {
        private final HashLib lib;
        private Pointer ctx;
        private final String alg;
        private final byte[] outBuf = new byte[128];
        private final long[] actual = new long[1];

        private ReusableContext(HashLib lib, Pointer ctx, String alg) {
            this.lib = lib;
            this.ctx = ctx;
            this.alg = alg;
        }

        public byte[] hashOnce(byte[] data) {
            if (ctx == null) {
                throw new IllegalStateException("Context already closed");
            }
            int rc = lib.hash_ctx_update(ctx, data, data.length);
            if (rc != HashLib.HASH_OK) {
                throw new IllegalStateException(lib.hash_strerror(rc) + " (" + alg + ")");
            }
            rc = lib.hash_ctx_final(ctx, outBuf, outBuf.length, 0, actual);
            if (rc != HashLib.HASH_OK) {
                throw new IllegalStateException(lib.hash_strerror(rc) + " (" + alg + ")");
            }
            return Arrays.copyOf(outBuf, (int) actual[0]);
        }

        /**
         * Zero-allocation variant writing digest directly into caller-provided `dest`.
         */
        public int hashOnceInto(byte[] data, byte[] dest) {
            if (ctx == null) {
                throw new IllegalStateException("Context already closed");
            }
            int rc = lib.hash_ctx_update(ctx, data, data.length);
            if (rc != HashLib.HASH_OK) {
                throw new IllegalStateException(lib.hash_strerror(rc));
            }
            rc = lib.hash_ctx_final(ctx, dest, dest.length, 0, actual);
            if (rc != HashLib.HASH_OK) {
                throw new IllegalStateException(lib.hash_strerror(rc));
            }
            return (int) actual[0];
        }

        @Override
        public void close() {
            if (ctx != null) {
                lib.hash_ctx_free(ctx);
                ctx = null;
            }
        }
    }
}
