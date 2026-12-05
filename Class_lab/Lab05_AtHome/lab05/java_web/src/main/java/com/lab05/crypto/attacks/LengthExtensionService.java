package com.lab05.crypto.attacks;

import com.lab05.crypto.nativehash.NativeHashService;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * FIPS 180-4 SHA-256 Length Extension Attack simulator and defense verification
 * backed by hash.dll via JNA (with optional ProcessBuilder execution of attacks/le_attack.py).
 */
public class LengthExtensionService {

    private static final int[] K = {
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
            0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
            0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
            0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
            0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
            0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
            0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
            0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
    };

    private final NativeHashService hashService;
    private final Path labRoot;
    private final SecureRandom random = new SecureRandom();

    public LengthExtensionService(NativeHashService hashService, Path labRoot) {
        this.hashService = hashService;
        this.labRoot = labRoot;
    }

    public Map<String, Object> run(String originalMsgStr, String appendDataStr, int requestedKeyLen, boolean runPython) {
        String origText = (originalMsgStr == null || originalMsgStr.isEmpty())
                ? "user=alice&role=user" : originalMsgStr;
        String appendText = (appendDataStr == null || appendDataStr.isEmpty())
                ? "&role=admin" : appendDataStr;

        int actualKeyLen = (requestedKeyLen >= 1 && requestedKeyLen <= 64)
                ? requestedKeyLen
                : (16 + random.nextInt(17)); // 16..32 bytes like attacks/le_attack.py

        byte[] secretKey = new byte[actualKeyLen];
        random.nextBytes(secretKey);

        byte[] origMsg = origText.getBytes(StandardCharsets.UTF_8);
        byte[] appendData = appendText.getBytes(StandardCharsets.UTF_8);

        // Server signs with 4 mechanisms using hash.dll (except HMAC-SHA256 via JCE Mac)
        byte[] sha256Mac = hashService.digest("SHA256", concat(secretKey, origMsg), 0);
        byte[] hmacMac = hmacSha256(secretKey, origMsg);
        byte[] sha3Mac = hashService.digest("SHA3-256", concat(secretKey, origMsg), 0);
        byte[] sha512256Mac = hashService.digest("SHA512-256", concat(secretKey, origMsg), 0);

        // Attacker brute-forces key length 1..64 without knowing secretKey
        int guessedKeyLen = -1;
        byte[] glueBytes = null;
        byte[] forgedMessage = null;
        byte[] forgedTag = null;

        int minGuess = Math.min(16, actualKeyLen);
        int maxGuess = Math.max(32, actualKeyLen);
        for (int klen = minGuess; klen <= maxGuess; klen++) {
            int origTotalLen = klen + origMsg.length;
            byte[] candidateGlue = padding(origTotalLen);
            byte[] candidateForgedMsg = concat(origMsg, candidateGlue, appendData);
            byte[] candidateTag = extendSha256(sha256Mac, origTotalLen, appendData);

            byte[] expectedServerTag = hashService.digest("SHA256", concat(secretKey, candidateForgedMsg), 0);
            if (MessageDigest.isEqual(candidateTag, expectedServerTag)) {
                guessedKeyLen = klen;
                glueBytes = candidateGlue;
                forgedMessage = candidateForgedMsg;
                forgedTag = candidateTag;
                break;
            }
        }

        if (forgedTag == null) {
            throw new IllegalStateException("Length extension failed unexpectedly");
        }

        // Verify that the same extension fails against HMAC-SHA256, SHA3-256, SHA512/256
        boolean hmacAccepted = verifyExtensionAgainstHmac(secretKey, origMsg, hmacMac, appendData);
        boolean sha3Accepted = verifyExtensionAgainstNative(secretKey, origMsg, sha3Mac, appendData, "SHA3-256");
        boolean sha512256Accepted = verifyExtensionAgainstNative(secretKey, origMsg, sha512256Mac, appendData, "SHA512-256");

        int origTotalBytes = guessedKeyLen + origMsg.length;
        long origTotalBits = origTotalBytes * 8L;
        byte[] bitLenBytes = Arrays.copyOfRange(glueBytes, glueBytes.length - 8, glueBytes.length);

        List<Map<String, Object>> comparisons = new ArrayList<>();
        comparisons.add(buildComparisonRow(
                "SHA-256(key || m)",
                "FORGED",
                true,
                sha256Mac,
                forgedTag,
                "Merkle-Damgård lộ toàn bộ trạng thái 256-bit ở digest nên kẻ tấn công tái tạo IV và nối thêm '" + appendText + "' hợp lệ."
        ));
        comparisons.add(buildComparisonRow(
                "HMAC-SHA256(key, m)",
                hmacAccepted ? "FORGED" : "BLOCKED",
                hmacAccepted,
                hmacMac,
                extendSha256(hmacMac, 64 + 32, appendData),
                "Hàm ngoài H((k ^ opad) || H((k ^ ipad) || m)) che kín trạng thái băm trong; mọi mở rộng đều bị từ chối."
        ));
        comparisons.add(buildComparisonRow(
                "SHA3-256(key || m)",
                sha3Accepted ? "FORGED" : "BLOCKED",
                sha3Accepted,
                sha3Mac,
                extendSha256(sha3Mac, origTotalBytes, appendData),
                "Cấu trúc Sponge (Keccak) giữ 512-bit capacity bí mật và dùng domain separation pad10*1, miễn nhiễm hoàn toàn Length Extension."
        ));
        comparisons.add(buildComparisonRow(
                "SHA-512/256(key || m)",
                sha512256Accepted ? "FORGED" : "BLOCKED",
                sha512256Accepted,
                sha512256Mac,
                extendSha256(sha512256Mac, origTotalBytes, appendData),
                "Cắt ngắn trạng thái nội 512-bit xuống 256-bit (che mất 256 bit trạng thái), không thể khôi phục IV để nối tiếp."
        ));

        Map<String, Object> res = new LinkedHashMap<>();
        res.put("originalMsg", origText);
        res.put("appendData", appendText);
        res.put("actualKeyLen", actualKeyLen);
        res.put("guessedKeyLen", guessedKeyLen);
        res.put("originalTagHex", NativeHashService.toHex(sha256Mac));
        res.put("glueBytesHex", NativeHashService.toHex(glueBytes));
        res.put("glueBytesLength", glueBytes.length);
        res.put("origTotalBytes", origTotalBytes);
        res.put("bitLengthBits", origTotalBits);
        res.put("bitLength8BytesHex", NativeHashService.toHex(bitLenBytes));
        res.put("bitLengthExplanation",
                String.format("8 byte cuối của glue padding (%s) mã hóa big-endian uint64 của (%d + %d) * 8 = %d bits (0x%016x).",
                        NativeHashService.toHex(bitLenBytes), guessedKeyLen, origMsg.length, origTotalBits, origTotalBits));
        res.put("forgedMessageHex", NativeHashService.toHex(forgedMessage));
        res.put("forgedMessageDisplay", toPrintableAscii(forgedMessage));
        res.put("forgedTagHex", NativeHashService.toHex(forgedTag));
        res.put("comparisons", comparisons);

        if (runPython) {
            res.put("pythonOutput", executePythonLeAttack());
        }
        return res;
    }

    private String executePythonLeAttack() {
        Path script = labRoot.resolve("attacks").resolve("le_attack.py");
        if (!Files.isRegularFile(script)) {
            return "Script not found: " + script;
        }
        try {
            ProcessBuilder pb = new ProcessBuilder("python", script.toString());
            pb.directory(script.getParent().toFile());
            pb.redirectErrorStream(true);
            Process proc = pb.start();
            StringBuilder out = new StringBuilder();
            try (BufferedReader reader = new BufferedReader(
                    new InputStreamReader(proc.getInputStream(), StandardCharsets.UTF_8))) {
                String line;
                while ((line = reader.readLine()) != null) {
                    out.append(line).append('\n');
                }
            }
            proc.waitFor();
            return out.toString();
        } catch (Exception ex) {
            return "ProcessBuilder execution note: " + ex.getMessage();
        }
    }

    private boolean verifyExtensionAgainstHmac(byte[] key, byte[] origMsg, byte[] hmacMac, byte[] append) {
        byte[] glue = padding(64 + 32);
        byte[] candidateMac = extendSha256(hmacMac, 64 + 32, append);
        byte[] expected = hmacSha256(key, concat(origMsg, glue, append));
        return MessageDigest.isEqual(candidateMac, expected);
    }

    private boolean verifyExtensionAgainstNative(byte[] key, byte[] origMsg, byte[] mac, byte[] append, String alg) {
        for (int klen = 16; klen <= 32; klen++) {
            int origLen = klen + origMsg.length;
            byte[] glue = padding(origLen);
            byte[] candidateMac = extendSha256(mac, origLen, append);
            byte[] expected = hashService.digest(alg, concat(key, origMsg, glue, append), 0);
            if (MessageDigest.isEqual(candidateMac, expected)) {
                return true;
            }
        }
        return false;
    }

    private static Map<String, Object> buildComparisonRow(
            String mechanism,
            String status,
            boolean accepted,
            byte[] originalTag,
            byte[] forgedTag,
            String explanation
    ) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("mechanism", mechanism);
        row.put("status", status);
        row.put("accepted", accepted);
        row.put("originalTagHex", NativeHashService.toHex(originalTag));
        row.put("attemptedForgedTagHex", NativeHashService.toHex(forgedTag));
        row.put("explanation", explanation);
        return row;
    }

    public static byte[] padding(int msgLenBytes) {
        int zeroPadLen = Math.floorMod(56 - (msgLenBytes + 1), 64);
        byte[] pad = new byte[1 + zeroPadLen + 8];
        pad[0] = (byte) 0x80;
        ByteBuffer.wrap(pad, pad.length - 8, 8).putLong(msgLenBytes * 8L);
        return pad;
    }

    public static byte[] extendSha256(byte[] origDigest, int origLenBytes, byte[] appendData) {
        int[] state = new int[8];
        ByteBuffer bb = ByteBuffer.wrap(origDigest);
        for (int i = 0; i < 8; i++) {
            state[i] = bb.getInt();
        }
        byte[] glue = padding(origLenBytes);
        int newTotalLen = origLenBytes + glue.length + appendData.length;
        byte[] paddedAppend = concat(appendData, padding(newTotalLen));
        for (int off = 0; off < paddedAppend.length; off += 64) {
            state = compress(state, paddedAppend, off);
        }
        byte[] out = new byte[32];
        ByteBuffer outBuf = ByteBuffer.wrap(out);
        for (int word : state) {
            outBuf.putInt(word);
        }
        return out;
    }

    private static int[] compress(int[] state, byte[] block, int offset) {
        int[] w = new int[64];
        ByteBuffer bb = ByteBuffer.wrap(block, offset, 64);
        for (int i = 0; i < 16; i++) {
            w[i] = bb.getInt();
        }
        for (int i = 16; i < 64; i++) {
            int s0 = Integer.rotateRight(w[i - 15], 7) ^ Integer.rotateRight(w[i - 15], 18) ^ (w[i - 15] >>> 3);
            int s1 = Integer.rotateRight(w[i - 2], 17) ^ Integer.rotateRight(w[i - 2], 19) ^ (w[i - 2] >>> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }

        int a = state[0], b = state[1], c = state[2], d = state[3];
        int e = state[4], f = state[5], g = state[6], h = state[7];

        for (int i = 0; i < 64; i++) {
            int S1 = Integer.rotateRight(e, 6) ^ Integer.rotateRight(e, 11) ^ Integer.rotateRight(e, 25);
            int ch = (e & f) ^ ((~e) & g);
            int temp1 = h + S1 + ch + K[i] + w[i];
            int S0 = Integer.rotateRight(a, 2) ^ Integer.rotateRight(a, 13) ^ Integer.rotateRight(a, 22);
            int maj = (a & b) ^ (a & c) ^ (b & c);
            int temp2 = S0 + maj;

            h = g;
            g = f;
            f = e;
            e = d + temp1;
            d = c;
            c = b;
            b = a;
            a = temp1 + temp2;
        }

        return new int[]{
                state[0] + a, state[1] + b, state[2] + c, state[3] + d,
                state[4] + e, state[5] + f, state[6] + g, state[7] + h
        };
    }

    private static byte[] hmacSha256(byte[] key, byte[] msg) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            return mac.doFinal(msg);
        } catch (Exception ex) {
            throw new IllegalStateException("HmacSHA256 failed", ex);
        }
    }

    private static byte[] concat(byte[]... parts) {
        int total = 0;
        for (byte[] p : parts) total += p.length;
        byte[] out = new byte[total];
        int pos = 0;
        for (byte[] p : parts) {
            System.arraycopy(p, 0, out, pos, p.length);
            pos += p.length;
        }
        return out;
    }

    private static String toPrintableAscii(byte[] data) {
        StringBuilder sb = new StringBuilder();
        for (byte b : data) {
            int u = b & 0xFF;
            if (u >= 32 && u <= 126) {
                sb.append((char) u);
            } else {
                sb.append(String.format("\\x%02x", u));
            }
        }
        return sb.toString();
    }
}
