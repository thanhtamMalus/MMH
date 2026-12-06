# Lab 05 — Hash Functions & Cryptanalysis

Hệ thống thực hành và minh họa các hàm băm mật mã cùng các kỹ thuật phân tích/tấn công mật mã, kết hợp:
- **Native Core (`C++17/20` + OpenSSL EVP):** Thư viện động `hash.dll` (trên Windows) và CLI `hashcli.exe`.
- **Backend (`Java 17` + Javalin 6.3.0 + JNA):** Cung cấp REST API (`/api/...`) và gọi hàm native từ `hash.dll`.
- **Frontend & Reverse Proxy:** Giao diện web trực quan phục vụ qua **HTTPS (TLS 1.3)** thông qua **Apache** reverse proxy chuyển tiếp `/api` tới backend Java (`127.0.0.1:8080`).
- **Công cụ & Dữ liệu tấn công (Python / HashClash / SHAttered):** Birthday & Yuval attack, Length Extension Attack, MD5 collision (`col1.bin`, `col2.bin`) và SHA-1 collision (`shattered-1.pdf`, `shattered-2.pdf`).

---

## 1. Cơ sở lý thuyết

### 1.1. Hàm băm mật mã (Cryptographic Hash Functions)
Hàm băm mật mã $H: \{0, 1\}^* \rightarrow \{0, 1\}^n$ ánh xạ dữ liệu độ dài bất kỳ sang chuỗi đầu ra độ dài cố định $n$-bit, cần thỏa mãn 3 tính chất cốt lõi:
- **Pre-image resistance (Chống nghịch ảnh thứ nhất):** Cho trước giá trị băm $h$, khó tìm được thông điệp $m$ sao cho $H(m) = h$.
- **Second pre-image resistance (Chống nghịch ảnh thứ hai):** Cho trước $m_1$, khó tìm được $m_2 \neq m_1$ sao cho $H(m_1) = H(m_2)$.
- **Collision resistance (Chống đụng độ / va chạm):** Khó tìm được bất kỳ cặp $(m_1, m_2)$ nào với $m_1 \neq m_2$ mà $H(m_1) = H(m_2)$.

### 1.2. Birthday Attack & Yuval Attack
- **Birthday Paradox (Nghịch lý ngày sinh):** Trong không gian đầu ra $2^n$ giá trị, xác suất xảy ra va chạm đạt khoảng $50\%$ sau xấp xỉ $2^{n/2}$ phép thử thay vì $2^n$ (giảm độ phức tạp từ $O(2^n)$ xuống $O(2^{n/2})$).
- **Yuval Attack:** Biến thể thực tế của birthday attack dùng để tạo hai thông điệp có ý nghĩa khác nhau (ví dụ hai phiên bản hợp đồng/văn bản) nhưng có cùng giá trị băm (hoặc cùng tiền tố băm mục tiêu) bằng cách chia nhỏ các biến thể câu chữ và đối chiếu bảng băm.

### 1.3. Length Extension Attack (Tấn công kéo dài thông điệp)
- Áp dụng cho các hàm băm xây dựng theo cấu trúc **Merkle–Damgård** (như MD5, SHA-1, SHA-256) khi xác thực thông điệp theo dạng $H(\text{secret} \parallel \text{message})$ (thiết kế MAC thiếu chuẩn).
- Do trạng thái nội bộ (internal state) sau khi băm $\text{secret} \parallel \text{message}$ chính là giá trị băm $H(\text{secret} \parallel \text{message})$ (với MD5/SHA-1/SHA-256), kẻ tấn công **không cần biết `secret`** vẫn có thể:
  1. Tính đúng **MD padding** tương ứng với độ dài $\text{len}(\text{secret}) + \text{len}(\text{message})$.
  2. Khởi tạo lại trạng thái hàm băm từ digest gốc và tiếp tục băm thêm phần dữ liệu nối thêm (`extension`).
  3. Tạo ra cặp `(message || padding || extension, forged_hash)` hợp lệ với cơ chế kiểm tra $H(\text{secret} \parallel \text{data})$.

### 1.4. Tấn công va chạm thực tế trên MD5 & SHA-1
- **MD5:** Đã bị phá vỡ hoàn toàn tính chống va chạm; các công cụ như `fastcoll` (HashClash) có thể tạo cặp va chạm có cùng prefix trong thời gian tính bằng giây.
- **SHA-1:** Đã bị phá vỡ va chạm thực tế (tiêu biểu là cuộc tấn công **SHAttered** với cặp file PDF `shattered-1.pdf` và `shattered-2.pdf` có cùng SHA-1 nhưng khác nội dung hiển thị/nhị phân).

---

## 2. Cấu trúc thư mục

```text
lab05/
├── attacks/                  # Các script Python mô phỏng & thực thi tấn công
│   ├── birthday.py           # Thử nghiệm Birthday attack
│   ├── birthday_results.csv  # Kết quả thống kê thử nghiệm birthday
│   ├── yuval.py              # Yuval attack trên hai biến thể văn bản
│   ├── contract_fair.txt     # Mẫu văn bản / hợp đồng phương án A
│   ├── contract_fraud.txt    # Mẫu văn bản / hợp đồng phương án B
│   ├── le_attack.py          # Script Length Extension Attack
│   ├── sha256_le.py          # Hỗ trợ Length Extension cho SHA-256
│   ├── make_twins.py         # Tạo cặp dữ liệu biến thể
│   └── show.py               # Hiển thị / đối chiếu kết quả
├── build/                    # Thư mục build CMake (tạo khi biên dịch)
│   └── bin/
│       ├── hash.dll          # Thư viện động C++ gọi qua JNA
│       ├── hashcli.exe       # Chương trình dòng lệnh kiểm thử băm
│       └── libhash.dll.a     # Import library (MinGW)
├── core/                     # Mã nguồn lõi C++
│   ├── include/
│   │   └── hash.h            # Khai báo các hàm băm & thông tin OpenSSL
│   └── src/
│       ├── hash.cpp          # Cài đặt băm qua OpenSSL EVP API
│       └── hashcli.cpp       # CLI thao tác trực tiếp với core
├── java_web/                 # Backend Java (Javalin 6.3.0 + JNA)
│   ├── pom.xml               # Cấu hình Maven & dependency Javalin/JNA
│   ├── src/                  # Mã nguồn Java REST API & JNA binding
│   └── target/
│       └── lab05-crypto-web.jar # File JAR đã đóng gói
├── md5/                      # Dữ liệu va chạm MD5
│   ├── prefix.txt            # Prefix chuẩn (64 bytes)
│   ├── col1.bin              # File va chạm MD5 thứ nhất (tạo từ fastcoll)
│   └── col2.bin              # File va chạm MD5 thứ hai (tạo từ fastcoll)
├── python_binding/           # Binding gọi thư viện native từ Python
│   ├── hash_wrapper.py
│   └── test_hash.py
├── pki/                      # Cấu hình chứng chỉ / CSR phục vụ TLS/HTTPS
│   └── csr.cnf
├── server/                   # File cấu hình reverse proxy
│   ├── apache_lab05.conf     # Cấu hình Apache (SSL/TLS + ProxyPass /api)
│   └── nginx_lab05.conf      # Cấu hình tham chiếu cho Nginx
├── sha1_test/                # Dữ liệu kiểm thử va chạm SHA-1
│   ├── shattered-1.pdf
│   ├── shattered-2.pdf
│   ├── switch.txt
│   ├── twin_fail.bin
│   └── twin_pass.bin
├── CMakeLists.txt            # Cấu hình build C++ & liên kết OpenSSL
└── start_demo.ps1            # Script hỗ trợ khởi chạy demo trên Windows

```

---

## 3. Hướng dẫn build và chạy

### 3.1. Build thư viện C++ (`hash.dll`) bằng CMake + MinGW

Mở **PowerShell** tại thư mục gốc `lab05`:

```powershell
cd [path]\lab05
Remove-Item -Recurse -Force build -ErrorAction SilentlyContinue
cmake -S . -B build -G "MinGW Makefiles" -DOPENSSL_ROOT_DIR="D:/cryptolib2026/openssl/gcc"
cmake --build build -j

```

> **Lưu ý về phiên bản OpenSSL:** `hash.dll` liên kết theo cấu hình CMake lúc biên dịch. Khi chạy runtime trên Windows, cần đưa thư mục chứa các file `.dll` phụ thuộc (thư mục `bin`/`lib` của bản OpenSSL tương ứng) vào `$env:PATH`.

### 3.2. Tạo cặp va chạm MD5 trên Linux (`fastcoll`) và chuyển sang Windows

Trên **Ubuntu/Linux**, tại thư mục `lab05/md5`:

```bash
cd ./lab05/md5
wc -c prefix.txt
time ~/hashclash/bin/md5_fastcoll -p prefix.txt -o col1.bin col2.bin
md5sum col1.bin col2.bin
sha256sum col1.bin col2.bin
cmp -l col1.bin col2.bin

```

### 3.3. Khởi chạy Backend Java (Javalin + JNA) trên Windows

Trước khi chạy, kiểm tra xem cổng `8080` có bị tiến trình khác chiếm dụng hay không:

```powershell
Get-NetTCPConnection -LocalPort 8080 -State Listen -ErrorAction SilentlyContinue | ForEach-Object { Get-Process -Id $_.OwningProcess }

```

Nếu cổng `8080` đang bị chiếm bởi tiến trình khác (ví dụ `AgentService` khi cần giải phóng cổng cho lab), dừng tiến trình đó rồi khởi động file `.jar`:

```powershell
# Nếu cần dừng tiến trình đang giữ port 8080 (chạy PowerShell quyền Admin nếu cần):
Get-NetTCPConnection -LocalPort 8080 -State Listen -ErrorAction SilentlyContinue | ForEach-Object { Stop-Process -Id $_.OwningProcess -Force -ErrorAction SilentlyContinue }

# Nạp đường dẫn DLL và chạy Java backend
$env:PATH = "C:\Strawberry\c\bin;D:\cryptolib2026\openssl\gcc\bin;" + $env:PATH
java "-Djna.library.path=D:\GitHub\MMH\Class_lab\Lab05_AtHome\lab05\build\bin" -jar "D:\GitHub\MMH\Class_lab\Lab05_AtHome\lab05\java_web\target\lab05-crypto-web.jar"

```

Kiểm tra nhanh API ở một cửa sổ PowerShell khác:

```powershell
curl.exe -i --max-time 5 [http://127.0.0.1:8080/api/info](http://127.0.0.1:8080/api/info)

```

### 3.4. Cấu hình Apache HTTPS Reverse Proxy & Truy cập Web

1. Bật các module proxy cần thiết trong `httpd.conf` (`mod_proxy`, `mod_proxy_http`) và cấu hình reverse proxy trong `httpd-ssl.conf` (hoặc include `server/apache_lab05.conf`):
```apache
ProxyPreserveHost On
ProxyPass        /api [http://127.0.0.1:8080/api](http://127.0.0.1:8080/api)
ProxyPassReverse /api [http://127.0.0.1:8080/api](http://127.0.0.1:8080/api)

```


2. Kiểm tra cấu hình và khởi động lại dịch vụ Apache:
```powershell
C:\Apache24\bin\httpd.exe -t
Restart-Service Apache2.4

```


3. Truy cập giao diện web qua HTTPS (ví dụ `https://ttam-mmh.wuaze.com`) và tải lại trang bằng `Ctrl + Shift + R` để kiểm tra trạng thái kết nối API và các tab chức năng:
* **01 Hash Workbench**
* **02 Birthday & Yuval Attack**
* **03 Length Extension Attack**
* **04 Real Collisions (MD5 & SHA-1)**



---

## 4. Thảo luận an toàn thông tin

### 4.1. Không sử dụng MD5 và SHA-1 cho mục đích bảo mật

* **MD5 (128-bit)** và **SHA-1 (160-bit)** không còn an toàn trước tấn công va chạm. Trong thực tế, việc tạo hai file hợp lệ nhưng khác nội dung có cùng giá trị băm cho phép đánh lừa quy trình kiểm tra tính toàn vẹn đơn giản, ký số/chứng chỉ cũ hoặc phân loại file dựa trên hash.
* **Khuyến nghị:** Chuyển sang họ **SHA-2** (`SHA-256`, `SHA-512`) hoặc **SHA-3** (`SHA3-256`, `SHA3-512`) cho băm dữ liệu và kiểm tra toàn vẹn.

### 4.2. Phòng chống Length Extension Attack

* Không tự xây dựng MAC theo kiểu $H(\text{key} \parallel \text{message})$ trên các thuật toán Merkle–Damgård (`MD5`, `SHA-1`, `SHA-256`).
* **Khuyến nghị:** Sử dụng **HMAC** (`HMAC-SHA256`, `HMAC-SHA512`) theo chuẩn RFC 2104 hoặc các thuật toán xác thực hiện đại như **KMAC** / **BLAKE2** / **AEAD** (ví dụ `AES-GCM` hoặc `ChaCha20-Poly1305`) khi cần xác thực thông điệp.

### 4.3. An toàn môi trường Lab & Triển khai Web

* **Cô lập môi trường thử nghiệm:** Các mẫu va chạm (`col1.bin`, `col2.bin`, `shattered-1.pdf`, `shattered-2.pdf`) và script tấn công chỉ nên chạy trong môi trường lab cô lập, không đưa trực tiếp lên hệ thống sản xuất.
* **Bảo vệ kênh truyền & cổng dịch vụ:** Sử dụng **TLS 1.2/1.3** qua reverse proxy khi phục vụ giao diện web, ràng buộc backend nội bộ trên `127.0.0.1` nếu không cần mở ra mạng ngoài, và quản lý khóa/chứng chỉ (`pki/`) tách biệt khỏi mã nguồn công khai trên Git.

```

Nếu bạn muốn thêm phần **danh sách chi tiết các endpoint REST API** (ví dụ `/api/info`, `/api/hash`, `/api/attack/...`) hoặc **bảng thông số đối chiếu kết quả thực nghiệm** từ ảnh chụp màn hình của bạn, hãy cho mình biết để bổ sung ngay vào `README.md`.

```