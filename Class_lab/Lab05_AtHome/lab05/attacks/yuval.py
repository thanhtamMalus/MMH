"""Task C2: Yuval's birthday attack generating two meaningful contracts with identical T-bit SHA-256 prefix."""

from __future__ import annotations

import argparse
import hashlib
import math
import time
from pathlib import Path


# 32 independent semantically neutral phrasing pairs (2^32 possible variants per contract)
SYNONYM_SLOTS: list[tuple[str, str]] = [
    ("CỘNG HÒA XÃ HỘI CHỦ NGHĨA VIỆT NAM", "CHXHCN VIỆT NAM"),
    ("Độc lập - Tự do - Hạnh phúc", "Độc lập – Tự do – Hạnh phúc"),
    ("HỢP ĐỒNG DỊCH VỤ PHẦN MỀM", "HỢP ĐỒNG CUNG CẤP DỊCH VỤ PHẦN MỀM"),
    ("Hôm nay, tại Thành phố Hồ Chí Minh,", "Hôm nay, tại TP. Hồ Chí Minh,"),
    ("hai bên gồm:", "các bên tham gia gồm:"),
    ("sau đây gọi là", "dưới đây gọi tắt là"),
    ("Bên sử dụng dịch vụ", "Bên thuê dịch vụ"),
    ("Bên cung cấp dịch vụ", "Nhà cung cấp dịch vụ"),
    ("cùng thống nhất", "cùng nhau nhất trí"),
    ("ký kết hợp đồng này", "lập và ký kết hợp đồng"),
    ("với các điều khoản sau:", "theo những điều khoản sau đây:"),
    ("Điều 1. Nội dung công việc", "Điều 1: Nội dung thực hiện"),
    ("Bên B đồng ý thực hiện", "Bên B cam kết thực hiện"),
    ("triển khai và kiểm thử", "xây dựng và kiểm thử"),
    ("hệ thống an toàn thông tin", "hệ thống bảo mật thông tin"),
    ("đảm bảo đúng tiến độ", "bảo đảm đúng thời hạn"),
    ("theo yêu cầu kỹ thuật", "đúng chuẩn mực kỹ thuật"),
    ("đã được hai bên phê duyệt", "được các bên thông qua"),
    ("Điều 2. Giá trị và thanh toán", "Điều 2: Chi phí và phương thức thanh toán"),
    ("Tổng giá trị hợp đồng là", "Tổng kinh phí của hợp đồng là"),
    ("Bằng chữ:", "Viết bằng chữ:"),
    ("Thanh toán bằng chuyển khoản", "Chi trả qua chuyển khoản ngân hàng"),
    ("trong vòng 07 ngày làm việc", "trong thời hạn 07 ngày làm việc"),
    ("kể từ ngày nhận hóa đơn hợp lệ", "tính từ ngày nhận đủ chứng từ hợp lệ"),
    ("Điều 3. Quyền và nghĩa vụ", "Điều 3: Trách nhiệm của các bên"),
    ("có trách nhiệm bảo mật", "có nghĩa vụ giữ bí mật"),
    ("mọi thông tin kỹ thuật", "toàn bộ dữ liệu kỹ thuật"),
    ("không được tiết lộ cho bên thứ ba", "không cung cấp cho bất kỳ bên thứ ba nào"),
    ("nếu không có sự đồng ý bằng văn bản", "khi chưa có chấp thuận bằng văn bản"),
    ("Điều 4. Hiệu lực hợp đồng", "Điều 4: Điều khoản thi hành"),
    ("Hợp đồng này có hiệu lực", "Văn bản hợp đồng bắt đầu có hiệu lực"),
    ("kể từ ngày đại diện hai bên ký tên.", "tính từ ngày hai bên ký xác nhận."),
]


def render_contract(variant_idx: int, is_fraud: bool, batch_salt: int = 0) -> bytes:
    """Render a realistic contract using bitmask `variant_idx` across SYNONYM_SLOTS."""
    s = [SYNONYM_SLOTS[i][(variant_idx >> i) & 1] for i in range(len(SYNONYM_SLOTS))]

    if is_fraud:
        amount_num = "1,000,000,000 VND"
        amount_words = "Một tỷ đồng chẵn"
    else:
        amount_num = "1,000,000 VND"
        amount_words = "Một triệu đồng chẵn"

    doc_code = f"HD-2026/{batch_salt + 1:02d}" if batch_salt > 0 else "HD-2026/01"

    text = (
        f"{s[0]}\n"
        f"{s[1]}\n"
        f"---\n"
        f"{s[2]} (Số: {doc_code})\n\n"
        f"{s[3]} {s[4]}\n"
        f"- Bên A ({s[6]}): Nguyễn Hoàng Thanh Tâm, {s[5]} Bên A.\n"
        f"- Bên B ({s[7]}): 25521638, {s[5]} Bên B.\n\n"
        f"Hai bên {s[8]} {s[9]} {s[10]}\n\n"
        f"{s[11]}\n"
        f"{s[12]} {s[13]} {s[14]}, {s[15]} {s[16]} {s[17]}.\n\n"
        f"{s[18]}\n"
        f"{s[19]}: {amount_num}.\n"
        f"{s[20]} {amount_words}.\n"
        f"{s[21]} {s[22]} {s[23]}.\n\n"
        f"{s[24]}\n"
        f"Các bên {s[25]} {s[26]}, {s[27]} {s[28]}.\n\n"
        f"{s[29]}\n"
        f"{s[30]} {s[31]}\n"
    )
    return text.encode("utf-8")


def run_yuval(bits: int, out_dir: Path) -> None:
    if not (1 <= bits <= 64):
        raise ValueError("Please choose T between 1 and 64 for practical runtime.")

    k = (bits + 1) // 2
    if k > len(SYNONYM_SLOTS):
        raise ValueError(f"T={bits} requires k={k} > {len(SYNONYM_SLOTS)} available slots")

    num_variants = 1 << k
    nbytes = (bits + 7) // 8
    shift = (8 * nbytes) - bits
    sha256 = hashlib.sha256

    print(f"Yuval attack on T={bits}-bit SHA-256 prefix (2^{k} = {num_variants:,} variants per side)")
    print(f"Expected collision probability for 2^{k} x 2^{k}: {1.0 - math.exp(-(num_variants ** 2) / (2.0 ** bits)):.2%}")

    t0 = time.perf_counter()
    batch_salt = 0
    total_hashes = 0

    while True:
        fair_table: dict[int, int] = {}
        for idx in range(num_variants):
            data = render_contract(idx, is_fraud=False, batch_salt=batch_salt)
            digest = sha256(data).digest()
            total_hashes += 1
            prefix = int.from_bytes(digest[:nbytes], "big") >> shift
            fair_table[prefix] = idx

        # Search up to 2^(k+1) fraud variants against the stored fair table
        max_fraud = min(1 << (k + 1), 1 << len(SYNONYM_SLOTS))
        for f_idx in range(max_fraud):
            fraud_data = render_contract(f_idx, is_fraud=True, batch_salt=batch_salt)
            digest = sha256(fraud_data).digest()
            total_hashes += 1
            prefix = int.from_bytes(digest[:nbytes], "big") >> shift

            fair_idx = fair_table.get(prefix)
            if fair_idx is not None:
                elapsed = max(time.perf_counter() - t0, 1e-9)
                fair_data = render_contract(fair_idx, is_fraud=False, batch_salt=batch_salt)

                out_dir.mkdir(parents=True, exist_ok=True)
                fair_path = out_dir / "contract_fair.txt"
                fraud_path = out_dir / "contract_fraud.txt"
                fair_path.write_bytes(fair_data)
                fraud_path.write_bytes(fraud_data)

                fair_hex = sha256(fair_data).hexdigest()
                fraud_hex = digest.hex()

                print("\n[YUVAL COLLISION FOUND]")
                print(f"  k                 : {k} (variant fair=#{fair_idx}, fraud=#{f_idx}, batch={batch_salt})")
                print(f"  Total hashes      : {total_hashes:,}")
                print(f"  Elapsed time      : {elapsed:.4f} s ({total_hashes / elapsed:,.1f} hashes/s)")
                print(f"  Matching {bits}-bit : 0x{prefix:0{(bits + 3) // 4}x}")
                print(f"  contract_fair.txt : {fair_hex} -> {fair_path}")
                print(f"  contract_fraud.txt: {fraud_hex} -> {fraud_path}")
                return

        batch_salt += 1


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Yuval's birthday attack creating two meaningful contracts with identical T-bit SHA-256 prefix."
    )
    parser.add_argument(
        "bits",
        nargs="?",
        type=int,
        default=40,
        help="Number of leading bits T to match (default: 40)",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=Path("."),
        help="Directory to save contract_fair.txt and contract_fraud.txt (default: current directory)",
    )
    args = parser.parse_args()
    run_yuval(args.bits, args.out_dir)


if __name__ == "__main__":
    main()
