package com.lab05.crypto.attacks;

import com.lab05.crypto.nativehash.NativeHashService;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Yuval's birthday attack generating two semantically distinct documents (fair vs. fraud)
 * with identical T-bit SHA-256 prefix using hash.dll via JNA.
 */
public class YuvalAttackService {

    private static final String[][] SYNONYM_SLOTS = {
            {"CỘNG HÒA XÃ HỘI CHỦ NGHĨA VIỆT NAM", "CHXHCN VIỆT NAM"},
            {"Độc lập - Tự do - Hạnh phúc", "Độc lập – Tự do – Hạnh phúc"},
            {"HỢP ĐỒNG DỊCH VỤ PHẦN MỀM", "HỢP ĐỒNG CUNG CẤP DỊCH VỤ PHẦN MỀM"},
            {"Hôm nay, tại Thành phố Hồ Chí Minh,", "Hôm nay, tại TP. Hồ Chí Minh,"},
            {"hai bên gồm:", "các bên tham gia gồm:"},
            {"sau đây gọi là", "dưới đây gọi tắt là"},
            {"Bên sử dụng dịch vụ", "Bên thuê dịch vụ"},
            {"Bên cung cấp dịch vụ", "Nhà cung cấp dịch vụ"},
            {"cùng thống nhất", "cùng nhau nhất trí"},
            {"ký kết hợp đồng này", "lập và ký kết hợp đồng"},
            {"với các điều khoản sau:", "theo những điều khoản sau đây:"},
            {"Điều 1. Nội dung công việc", "Điều 1: Nội dung thực hiện"},
            {"Bên B đồng ý thực hiện", "Bên B cam kết thực hiện"},
            {"triển khai và kiểm thử", "xây dựng và kiểm thử"},
            {"hệ thống an toàn thông tin", "hệ thống bảo mật thông tin"},
            {"đảm bảo đúng tiến độ", "bảo đảm đúng thời hạn"},
            {"theo yêu cầu kỹ thuật", "đúng chuẩn mực kỹ thuật"},
            {"đã được hai bên phê duyệt", "được các bên thông qua"},
            {"Điều 2. Giá trị và thanh toán", "Điều 2: Chi phí và phương thức thanh toán"},
            {"Tổng giá trị hợp đồng là", "Tổng kinh phí của hợp đồng là"},
            {"Thanh toán bằng chuyển khoản", "Chi trả qua chuyển khoản ngân hàng"},
            {"trong vòng 07 ngày làm việc", "trong thời hạn 07 ngày làm việc"},
            {"Hợp đồng này có hiệu lực", "Văn bản hợp đồng bắt đầu có hiệu lực"},
            {"kể từ ngày đại diện hai bên ký tên.", "tính từ ngày hai bên ký xác nhận."}
    };

    private static final String[][] CUSTOM_VARIATION_MARKERS = {
            {"", " "},
            {",", ";"},
            {"-", "–"},
            {".", ". "},
            {"\n", "\n "},
            {"  ", " "}
    };

    private final NativeHashService hashService;

    public YuvalAttackService(NativeHashService hashService) {
        this.hashService = hashService;
    }

    public Map<String, Object> run(int requestedBits, String fairInput, String fraudInput) {
        int bits = Math.max(8, Math.min(36, requestedBits));
        int k = (bits + 1) / 2;
        int variantsPerSide = 1 << k;
        int nbytes = (bits + 7) / 8;
        int shift = (8 * nbytes) - bits;
        int hexChars = (bits + 3) / 4;

        boolean useDefault = (fairInput == null || fairInput.isBlank()
                || fraudInput == null || fraudInput.isBlank());

        byte[] digestBuf = new byte[64];
        long startNs = System.nanoTime();
        long totalAttempts = 0;

        try (NativeHashService.ReusableContext ctx = hashService.newContext("SHA256")) {
            for (int batch = 0; batch < 16; batch++) {
                Map<Long, Integer> fairTable = new HashMap<>(variantsPerSide * 2);
                for (int idx = 0; idx < variantsPerSide; idx++) {
                    String text = useDefault
                            ? renderDefaultContract(idx, false, batch)
                            : renderCustomVariant(fairInput, idx, batch, bits);
                    ctx.hashOnceInto(text.getBytes(StandardCharsets.UTF_8), digestBuf);
                    totalAttempts++;
                    long prefix = BirthdayAttackService.extractPrefix(digestBuf, nbytes, shift);
                    fairTable.put(prefix, idx);
                }

                int maxFraud = Math.min(variantsPerSide * 4, 1 << 22);
                for (int fIdx = 0; fIdx < maxFraud; fIdx++) {
                    String fraudText = useDefault
                            ? renderDefaultContract(fIdx, true, batch)
                            : renderCustomVariant(fraudInput, fIdx, batch, bits);
                    ctx.hashOnceInto(fraudText.getBytes(StandardCharsets.UTF_8), digestBuf);
                    totalAttempts++;
                    long prefix = BirthdayAttackService.extractPrefix(digestBuf, nbytes, shift);

                    Integer fairIdx = fairTable.get(prefix);
                    if (fairIdx != null) {
                        long elapsedNs = Math.max(1L, System.nanoTime() - startNs);
                        double elapsedMs = elapsedNs / 1_000_000.0;
                        double rate = totalAttempts / (elapsedNs / 1_000_000_000.0);

                        String fairText = useDefault
                                ? renderDefaultContract(fairIdx, false, batch)
                                : renderCustomVariant(fairInput, fairIdx, batch, bits);

                        String fairHash = NativeHashService.toHex(
                                ctx.hashOnce(fairText.getBytes(StandardCharsets.UTF_8))
                        );
                        String fraudHash = NativeHashService.toHex(Arrays.copyOf(digestBuf, 32));
                        String prefixHex = String.format("%0" + hexChars + "x", prefix);

                        Map<String, Object> res = new LinkedHashMap<>();
                        res.put("bits", bits);
                        res.put("prefixHexChars", hexChars);
                        res.put("k", k);
                        res.put("variantsPerSide", variantsPerSide);
                        res.put("totalAttempts", totalAttempts);
                        res.put("elapsedMs", Math.round(elapsedMs * 100.0) / 100.0);
                        res.put("rateHashesPerSec", Math.round(rate));
                        res.put("matchingPrefixHex", prefixHex);
                        res.put("mode", useDefault ? "default-contracts" : "custom-texts");
                        res.put("fairVariantIdx", fairIdx);
                        res.put("fraudVariantIdx", fIdx);
                        res.put("fairContract", fairText);
                        res.put("fairHash", fairHash);
                        res.put("fraudContract", fraudText);
                        res.put("fraudHash", fraudHash);
                        return res;
                    }
                }
            }
        }

        throw new IllegalStateException("Could not find Yuval collision within batch limit");
    }

    private static String renderDefaultContract(int variantIdx, boolean isFraud, int batch) {
        String[] s = new String[SYNONYM_SLOTS.length];
        for (int i = 0; i < SYNONYM_SLOTS.length; i++) {
            s[i] = SYNONYM_SLOTS[i][(variantIdx >>> i) & 1];
        }
        String amount = isFraud ? "1,000,000,000 VND (Một tỷ đồng)" : "1,000,000 VND (Một triệu đồng)";
        String docNo = String.format("HD-2026/%02d", batch + 1);
        return s[0] + "\n"
                + s[1] + "\n"
                + "---\n"
                + s[2] + " (Số: " + docNo + ")\n\n"
                + s[3] + " " + s[4] + "\n"
                + "- Bên A (" + s[6] + "): Công ty Công Nghệ Alpha, " + s[5] + " Bên A.\n"
                + "- Bên B (" + s[7] + "): Nhóm Kỹ Thuật Lab 05, " + s[5] + " Bên B.\n\n"
                + "Hai bên " + s[8] + " " + s[9] + " " + s[10] + "\n\n"
                + s[11] + "\n"
                + s[12] + " " + s[13] + " " + s[14] + ", " + s[15] + " " + s[16] + " " + s[17] + ".\n\n"
                + s[18] + "\n"
                + s[19] + ": " + amount + ".\n"
                + s[20] + " " + s[21] + ".\n\n"
                + s[22] + " " + s[23] + "\n";
    }

    private static String renderCustomVariant(String baseText, int variantIdx, int batch, int bits) {
        // Apply 24 semantically neutral whitespace/comment variations across lines or trailing metadata
        StringBuilder sb = new StringBuilder(baseText.stripTrailing());
        sb.append("\n\n[Ref #").append(batch + 1).append(":");
        int slotCount = Math.max(20, (bits + 1) / 2 + 2);
        for (int i = 0; i < slotCount; i++) {
            int bit = (variantIdx >>> i) & 1;
            if (i < 16) {
                sb.append(bit == 0 ? " " : "\t");
            } else {
                String[] pair = CUSTOM_VARIATION_MARKERS[i % CUSTOM_VARIATION_MARKERS.length];
                sb.append(pair[bit]);
            }
        }
        sb.append("]");
        return sb.toString();
    }
}
