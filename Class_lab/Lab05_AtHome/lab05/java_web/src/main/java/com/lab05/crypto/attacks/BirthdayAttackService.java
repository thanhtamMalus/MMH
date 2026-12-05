package com.lab05.crypto.attacks;

import com.lab05.crypto.nativehash.NativeHashService;

import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Runs truncated SHA-256 birthday collision search backed by hash.dll via JNA.
 */
public class BirthdayAttackService {

    private final NativeHashService hashService;

    public BirthdayAttackService(NativeHashService hashService) {
        this.hashService = hashService;
    }

    public Map<String, Object> run(int requestedBits) {
        int bits = Math.max(8, Math.min(36, requestedBits));
        int nbytes = (bits + 7) / 8;
        int shift = (8 * nbytes) - bits;
        int hexChars = (bits + 3) / 4;

        Map<Long, Integer> seen = new HashMap<>(1 << Math.min(18, (bits / 2) + 2));
        byte[] digestBuf = new byte[64];

        long startNs = System.nanoTime();
        long attempts = 0;

        try (NativeHashService.ReusableContext ctx = hashService.newContext("SHA256")) {
            for (int i = 0; i < 20_000_000; i++) {
                byte[] msg = ("lab05-bday-" + i).getBytes(StandardCharsets.US_ASCII);
                ctx.hashOnceInto(msg, digestBuf);
                attempts++;

                long prefix = extractPrefix(digestBuf, nbytes, shift);
                Integer prev = seen.get(prefix);
                if (prev != null) {
                    long elapsedNs = Math.max(1L, System.nanoTime() - startNs);
                    double elapsedMs = elapsedNs / 1_000_000.0;
                    double elapsedSec = elapsedNs / 1_000_000_000.0;
                    double rate = attempts / elapsedSec;
                    double theoretical = Math.sqrt(Math.PI / 2.0) * Math.pow(2.0, bits / 2.0);
                    double fullHashes = Math.sqrt(Math.PI / 2.0) * Math.pow(2.0, 128.0);
                    double fullYears = (fullHashes / rate) / (365.25 * 24.0 * 3600.0);

                    String msg1 = "lab05-bday-" + prev;
                    String msg2 = "lab05-bday-" + i;
                    String hash1 = NativeHashService.toHex(ctx.hashOnce(msg1.getBytes(StandardCharsets.US_ASCII)));
                    String hash2 = NativeHashService.toHex(java.util.Arrays.copyOf(digestBuf, 32));
                    String prefixHex = String.format("%0" + hexChars + "x", prefix);

                    Map<String, Object> res = new LinkedHashMap<>();
                    res.put("bits", bits);
                    res.put("prefixHexChars", hexChars);
                    res.put("attempts", attempts);
                    res.put("theoreticalExpected", Math.round(theoretical * 100.0) / 100.0);
                    res.put("elapsedMs", Math.round(elapsedMs * 100.0) / 100.0);
                    res.put("rateHashesPerSec", Math.round(rate));
                    res.put("matchingPrefixHex", prefixHex);
                    res.put("msg1", msg1);
                    res.put("hash1", hash1);
                    res.put("msg2", msg2);
                    res.put("hash2", hash2);
                    res.put("fullSha256EstimateYears", String.format("%.3e", fullYears));
                    return res;
                }
                seen.put(prefix, i);
            }
        }

        throw new IllegalStateException("Exceeded maximum search iterations without finding collision");
    }

    static long extractPrefix(byte[] digest, int nbytes, int shift) {
        long val = 0;
        for (int i = 0; i < nbytes; i++) {
            val = (val << 8) | (digest[i] & 0xFFL);
        }
        return val >>> shift;
    }
}
