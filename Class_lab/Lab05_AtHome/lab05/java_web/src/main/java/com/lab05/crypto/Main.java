package com.lab05.crypto;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.lab05.crypto.attacks.BirthdayAttackService;
import com.lab05.crypto.attacks.CollisionAuditService;
import com.lab05.crypto.attacks.LengthExtensionService;
import com.lab05.crypto.attacks.YuvalAttackService;
import com.lab05.crypto.nativehash.NativeHashService;
import io.javalin.Javalin;
import io.javalin.http.Context;
import io.javalin.http.UploadedFile;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Javalin REST API backend listening on 127.0.0.1:8080 behind Apache TLS 1.3 reverse proxy.
 */
public class Main {

    private static final ObjectMapper JSON = new ObjectMapper();

    public static void main(String[] args) {
        Path labRoot = resolveLabRoot();
        NativeHashService hashService = new NativeHashService();
        BirthdayAttackService birthdayService = new BirthdayAttackService(hashService);
        YuvalAttackService yuvalService = new YuvalAttackService(hashService);
        LengthExtensionService leService = new LengthExtensionService(hashService, labRoot);
        CollisionAuditService collisionService = new CollisionAuditService(hashService, labRoot);

        int port = Integer.parseInt(System.getProperty("server.port", "8080"));
        String host = System.getProperty("server.host", "127.0.0.1");

        Javalin app = Javalin.create(config -> {
            config.http.maxRequestSize = 32 * 1024 * 1024L;
            config.bundledPlugins.enableCors(cors -> cors.addRule(it -> it.anyHost()));
        });

        app.exception(IllegalArgumentException.class, (e, ctx) -> {
            ctx.status(400).json(errorBody(e.getMessage()));
        });

        app.exception(Exception.class, (e, ctx) -> {
            ctx.status(500).json(errorBody(e.getMessage() != null ? e.getMessage() : e.getClass().getSimpleName()));
        });

        // 1. GET /api/info
        app.get("/api/info", ctx -> {
            Map<String, Object> info = new LinkedHashMap<>();
            info.put("status", "ok");
            info.put("domain", "ttam-mmh.wuaze.com");
            info.put("nativeLibrary", "hash.dll (OpenSSL 3 EVP via JNA)");
            info.put("opensslVersion", hashService.getOpensslVersion());
            info.put("labRoot", labRoot.toString());
            info.put("algorithms", hashService.listAlgorithms());
            ctx.json(info);
        });

        // 2. POST /api/hash (supports JSON text/hex/base64 or multipart file upload)
        app.post("/api/hash", ctx -> handleHash(ctx, hashService));

        // 3. POST /api/attack/birthday
        app.post("/api/attack/birthday", ctx -> {
            Map<String, Object> body = readJsonBody(ctx);
            int bits = intParam(body.get("bits"), 28);
            ctx.json(birthdayService.run(bits));
        });

        // 4. POST /api/attack/yuval
        app.post("/api/attack/yuval", ctx -> {
            Map<String, Object> body = readJsonBody(ctx);
            int bits = intParam(body.get("bits"), 28);
            String fairText = strParam(body.get("fairText"), "");
            String fraudText = strParam(body.get("fraudText"), "");
            ctx.json(yuvalService.run(bits, fairText, fraudText));
        });

        // 5. POST /api/attack/length-extension
        app.post("/api/attack/length-extension", ctx -> {
            Map<String, Object> body = readJsonBody(ctx);
            String originalMsg = strParam(body.get("originalMsg"), "user=alice&role=user");
            String appendData = strParam(body.get("appendData"), "&role=admin");
            int keyLen = intParam(body.get("keyLen"), 0);
            boolean usePython = Boolean.parseBoolean(String.valueOf(body.getOrDefault("usePython", "false")));
            ctx.json(leService.run(originalMsg, appendData, keyLen, usePython));
        });

        // 6. GET /api/attack/collisions
        app.get("/api/attack/collisions", ctx -> ctx.json(collisionService.auditAll()));

        System.out.println("Lab05 Native OpenSSL: " + hashService.getOpensslVersion());
        System.out.println("Lab05 Root: " + labRoot);
        app.start(host, port);
    }

    private static void handleHash(Context ctx, NativeHashService hashService) throws Exception {
        String contentType = ctx.contentType() != null ? ctx.contentType().toLowerCase() : "";
        String alg;
        int outlen;
        byte[] payload;
        String sourceLabel;

        if (contentType.contains("multipart/form-data")) {
            alg = ctx.formParam("alg");
            if (alg == null || alg.isBlank()) alg = "SHA256";
            outlen = parseIntSafe(ctx.formParam("outlen"), 0);
            UploadedFile file = ctx.uploadedFile("file");
            if (file != null) {
                sourceLabel = "file:" + file.filename();
                Path temp = Files.createTempFile("lab05-upload-", ".bin");
                try {
                    try (InputStream is = file.content()) {
                        Files.copy(is, temp, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
                    }
                    long size = Files.size(temp);
                    long t0 = System.nanoTime();
                    byte[] digest = hashService.digestFile(alg, temp, outlen);
                    double elapsedMs = (System.nanoTime() - t0) / 1_000_000.0;
                    ctx.json(buildHashResponse(alg, sourceLabel, size, digest, elapsedMs, hashService));
                    return;
                } finally {
                    Files.deleteIfExists(temp);
                }
            } else {
                String text = ctx.formParam("text");
                payload = (text != null ? text : "").getBytes(StandardCharsets.UTF_8);
                sourceLabel = "text";
            }
        } else {
            Map<String, Object> body = readJsonBody(ctx);
            alg = strParam(body.get("alg"), "SHA256");
            outlen = intParam(body.get("outlen"), 0);
            String encoding = strParam(body.get("encoding"), "utf8").toLowerCase();
            String text = strParam(body.get("text"), "");

            if ("hex".equals(encoding)) {
                payload = decodeHex(text.replaceAll("\\s+", ""));
                sourceLabel = "hex";
            } else if ("base64".equals(encoding)) {
                payload = Base64.getDecoder().decode(text.trim());
                sourceLabel = "base64";
            } else {
                payload = text.getBytes(StandardCharsets.UTF_8);
                sourceLabel = "utf8";
            }
        }

        long t0 = System.nanoTime();
        byte[] digest = hashService.digest(alg, payload, outlen);
        double elapsedMs = (System.nanoTime() - t0) / 1_000_000.0;
        ctx.json(buildHashResponse(alg, sourceLabel, payload.length, digest, elapsedMs, hashService));
    }

    private static Map<String, Object> buildHashResponse(
            String alg,
            String source,
            long inputBytes,
            byte[] digest,
            double elapsedMs,
            NativeHashService hashService
    ) {
        Map<String, Object> res = new LinkedHashMap<>();
        res.put("alg", alg.toUpperCase());
        res.put("source", source);
        res.put("inputBytes", inputBytes);
        res.put("digestBytes", digest.length);
        res.put("digestBits", digest.length * 8);
        res.put("hex", NativeHashService.toHex(digest));
        res.put("base64", Base64.getEncoder().encodeToString(digest));
        res.put("elapsedMs", Math.round(elapsedMs * 1000.0) / 1000.0);
        res.put("opensslVersion", hashService.getOpensslVersion());
        return res;
    }

    private static Map<String, Object> readJsonBody(Context ctx) {
        String raw = ctx.body();
        if (raw == null || raw.isBlank()) {
            return Collections.emptyMap();
        }
        try {
            return JSON.readValue(raw, new TypeReference<Map<String, Object>>() {});
        } catch (Exception ex) {
            throw new IllegalArgumentException("Invalid JSON request body: " + ex.getMessage());
        }
    }

    private static Map<String, Object> errorBody(String message) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("error", true);
        m.put("message", message);
        return m;
    }

    private static int intParam(Object val, int fallback) {
        if (val == null) return fallback;
        if (val instanceof Number) return ((Number) val).intValue();
        return parseIntSafe(String.valueOf(val), fallback);
    }

    private static int parseIntSafe(String s, int fallback) {
        if (s == null || s.isBlank()) return fallback;
        try {
            return Integer.parseInt(s.trim());
        } catch (NumberFormatException ex) {
            return fallback;
        }
    }

    private static String strParam(Object val, String fallback) {
        return val != null ? String.valueOf(val) : fallback;
    }

    private static byte[] decodeHex(String hex) {
        if (hex.length() % 2 != 0) {
            throw new IllegalArgumentException("Hex input must have an even number of characters");
        }
        byte[] out = new byte[hex.length() / 2];
        for (int i = 0; i < out.length; i++) {
            int hi = Character.digit(hex.charAt(i * 2), 16);
            int lo = Character.digit(hex.charAt(i * 2 + 1), 16);
            if (hi < 0 || lo < 0) {
                throw new IllegalArgumentException("Invalid hex character at index " + (i * 2));
            }
            out[i] = (byte) ((hi << 4) | lo);
        }
        return out;
    }

    private static Path resolveLabRoot() {
        String prop = System.getProperty("lab05.root");
        if (prop != null && !prop.isBlank()) {
            Path p = Paths.get(prop).toAbsolutePath().normalize();
            if (Files.isDirectory(p)) return p;
        }
        Path cwd = Paths.get("").toAbsolutePath().normalize();
        if (Files.isDirectory(cwd.resolve("build")) && Files.isDirectory(cwd.resolve("attacks"))) {
            return cwd;
        }
        if (cwd.getParent() != null && Files.isDirectory(cwd.getParent().resolve("attacks"))) {
            return cwd.getParent();
        }
        return Paths.get("D:\\GitHub\\MMH\\Class_lab\\Lab05_AtHome\\lab05");
    }
}
