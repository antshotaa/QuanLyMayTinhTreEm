# OpenGuard Kids

**Ứng dụng hỗ trợ quản lý việc sử dụng máy tính của trẻ em**

*Công cụ đồng hành cùng con, không phải phần mềm theo dõi lén.*

## 1. Giới thiệu

OpenGuard Kids là hệ thống hỗ trợ phụ huynh quản lý và giám sát minh bạch việc sử dụng máy tính của trẻ em trên nền tảng Windows.

Hệ thống được xây dựng theo mô hình Client–Server, gồm ba thành phần chính:

- **OGK-Agent:** Chương trình chạy trên máy tính Windows của trẻ, chịu trách nhiệm giám sát hoạt động, thực thi chính sách và đồng bộ dữ liệu với Server.
- **OGK-Server:** Máy chủ sử dụng FastAPI để xác thực, quản lý thiết bị, lưu trữ dữ liệu, xử lý chính sách và cung cấp API.
- **Dashboard:** Giao diện web cho phụ huynh quản lý thiết bị, cấu hình chính sách và xem báo cáo; đồng thời cung cấp giao diện minh bạch dành cho trẻ.

Dự án được phát triển bằng Python 3.11+, FastAPI và SQLite, phục vụ mục đích học tập và nghiên cứu về lập trình hệ thống, mạng máy tính, bảo mật và kiến trúc Client–Server.

## 2. Mục tiêu

- Quản lý thời gian sử dụng máy tính của trẻ.
- Kiểm soát ứng dụng và website theo chính sách của phụ huynh.
- Ghi nhận và thống kê hoạt động sử dụng máy tính.
- Cho phép phụ huynh quản lý thiết bị từ xa.
- Cung cấp giao diện minh bạch để trẻ biết những thông tin nào đang được ghi nhận.
- Bảo vệ dữ liệu cá nhân thông qua xác thực, phân quyền và mã hóa.

## 3. Kiến trúc hệ thống

```text
                    OPEN GUARD KIDS
                           |
          +----------------+----------------+
          |                |                |
      OGK-Agent        OGK-Server        Dashboard
      (Windows)        (FastAPI)          (Web)
          |                |                |
   +------+-------+        |         +------+------+
   |              |        |         |             |
Process       DNS Proxy    |      Parent View  Child View
Monitor                    |
Usage Tracker              |
Policy Enforcer             |
Local Storage               |
          |                 |
          +------ HTTPS ----+
                            |
                       SQLite
                            |
                 Events / Policies
                 Users / Devices
                 Audit Logs
```

### Luồng hoạt động

1. Phụ huynh đăng nhập vào Dashboard.
2. Phụ huynh tạo hồ sơ trẻ và mã ghép đôi thiết bị.
3. Agent gửi mã ghép đôi và thông tin định danh thiết bị lên Server.
4. Server xác thực và cấp thông tin xác thực cho Agent.
5. Agent nhận chính sách và thực hiện giám sát trên máy Windows.
6. Các sự kiện hoạt động được gửi lên Server.
7. Server lưu trữ và tổng hợp dữ liệu.
8. Phụ huynh và trẻ xem báo cáo thông qua Dashboard.

## 4. Các chức năng chính

### 4.1. Quản lý tài khoản

- Đăng ký và đăng nhập phụ huynh.
- Quản lý tài khoản trẻ.
- Phân biệt các vai trò `parent`, `child-view` và `admin`.
- Quản lý phiên đăng nhập và đăng xuất.
- Khóa tài khoản khi đăng nhập sai nhiều lần.

### 4.2. Quản lý trẻ và thiết bị

- Tạo hồ sơ trẻ.
- Tạo mã ghép đôi 8 ký tự, có thời hạn 10 phút.
- Liên kết thiết bị Windows với hồ sơ trẻ.
- Quản lý nhiều trẻ và nhiều thiết bị.

### 4.3. Quản lý chính sách

Phụ huynh có thể cấu hình:

- Hạn mức sử dụng máy tính ngày thường.
- Hạn mức sử dụng cuối tuần.
- Danh sách ứng dụng bị chặn.
- Danh sách tên miền bị chặn (`blocked_domains`) và tên miền được phép (`allowed_domains`).
- Lịch sử dụng theo tuần với độ phân giải 30 phút.
- Chính sách được đánh số phiên bản và bảo vệ bằng HMAC.

### 4.4. Giám sát hoạt động

Hệ thống hỗ trợ ghi nhận các loại sự kiện:

- `app_start`
- `app_stop`
- `domain_query`
- `domain_usage`
- `blocked_app`
- `blocked_domain`
- `false_block_report`
- `quota_warning`
- `locked`
- `unlock_request`
- `override_granted`

Dữ liệu ghi nhận tập trung vào tên ứng dụng, tên miền, thời gian sử dụng và dấu thời gian; không chủ động thu thập nội dung tin nhắn, phím gõ hoặc ảnh chụp màn hình.

### 4.5. Dashboard và báo cáo

Dashboard cung cấp:

- Biểu đồ thời lượng sử dụng hôm nay.
- Biểu đồ hoạt động trong 7 ngày gần nhất.
- Top 10 ứng dụng.
- Top 10 tên miền.
- Thống kê số lần bị chặn.
- Danh sách yêu cầu của trẻ.
- Nhật ký kiểm toán thay đổi chính sách.
- Xuất báo cáo CSV.

### 4.6. Giao diện dành cho trẻ

Giao diện trẻ được thiết kế để:

- Xem thời lượng sử dụng.
- Xem hạn mức sử dụng.
- Xem hoạt động ứng dụng và website.
- Xem thống kê bị chặn.
- Xem nhật ký thay đổi chính sách.
- Gửi yêu cầu tới phụ huynh.

### 4.7. Browser Test Mode

Dự án có chế độ thử nghiệm hoạt động trình duyệt.

Chế độ này cho phép trẻ:

- Chọn hoặc nhập địa chỉ website.
- Mở website trong tab mới.
- Ghi nhận tên miền và thời gian truy cập thử nghiệm.
- Gửi sự kiện lên FastAPI.
- Kiểm tra dữ liệu được tổng hợp trên Dashboard phụ huynh.

**Lưu ý:** Browser Test Mode chỉ ghi nhận những lượt truy cập được thực hiện thông qua giao diện thử nghiệm. Chức năng này không tự giám sát toàn bộ tab Chrome hoặc các ứng dụng khác trên điện thoại.

## 5. Công nghệ sử dụng

| Thành phần | Công nghệ |
|---|---|
| Ngôn ngữ Backend | Python 3.11+ |
| Web Framework | FastAPI |
| ASGI Server | Uvicorn |
| Database | SQLite |
| Validation | Pydantic |
| Frontend | HTML, CSS, JavaScript |
| Windows Monitoring | psutil, pywin32 |
| Authentication | Scrypt, Token |
| Data Encryption | AES-GCM (phần triển khai) |
| Policy Integrity | HMAC |
| Testing | Pytest |
| Packet Analysis | Wireshark |

## 6. Cấu trúc thư mục

```text
QuanLyMayTinhTreEm/
│
├── agent/
│   ├── api/
│   │   ├── client.py
│   │   ├── command_listener.py
│   │   └── crypto.py
│   ├── core/
│   │   ├── agent.py
│   │   └── windows_service.py
│   ├── enforcement/
│   │   └── policy_enforcer.py
│   ├── monitor/
│   │   ├── process_monitor.py
│   │   ├── usage_tracker.py
│   │   └── windows_platform.py
│   ├── network/
│   │   ├── dns_proxy.py
│   │   ├── domain_categories.json
│   │   ├── domain_classifier.py
│   │   ├── domain_usage.py
│   │   └── windows_dns.py
│   ├── storage/
│   │   └── local_store.py
│   ├── ui/
│   │   └── tray_app.py
│   ├── config.py
│   ├── ipc.py
│   ├── main.py
│   └── requirements.txt
│
├── server/
│   ├── main.py
│   ├── routes.py
│   ├── auth.py
│   ├── database.py
│   ├── events.py
│   ├── policy.py
│   ├── enroll.py
│   ├── seed.py
│   └── requirements.txt
│
├── dashboard/
│   ├── index.html
│   └── child-test.html
│
├── tests/
│   ├── conftest.py
│   ├── test_auth.py
│   ├── test_event.py
│   ├── test_policy.py
│   ├── test_enroll.py
│   ├── test_dns_classifier.py
│   ├── test_dashboard_security.py
│   ├── test_agent_tray_and_enforcement.py
│   ├── test_integration.py
│   └── test_domains_dataset.json
│
├── docs/
│   ├── BaoCao.docx
│   ├── BaoCaoKyThuatMang.pdf
│   ├── PRIVACY.md
│   ├── THREATMODEL.md
│   └── AI_USAGE.md
│
├── README.md
└── .gitignore
```

Đây là cấu trúc các thành phần chính; một số module và thư mục có thể được mở rộng trong quá trình phát triển.

## 7. Yêu cầu hệ thống

### Phần mềm

- Windows 10/11 64-bit đối với Agent.
- Python 3.11 trở lên.
- Git.
- Visual Studio Code hoặc IDE Python tương đương.
- Wireshark (phục vụ kiểm thử mạng).

### Phần cứng

- Máy tính có khả năng chạy Windows 10/11.
- Kết nối mạng LAN hoặc Internet.
- Quyền Administrator khi cài đặt và cấu hình một số thành phần hệ thống của Agent.

## 8. Cài đặt và chạy Backend

### Bước 1. Clone repository

```bash
git clone https://github.com/antshotaa/QuanLyMayTinhTreEm

cd QuanLyMayTinhTreEm
```

### Bước 2. Tạo môi trường ảo

Trên Windows PowerShell:

```powershell
python -m venv .venv

.venv\Scripts\Activate.ps1
```

Nếu PowerShell không cho phép kích hoạt môi trường ảo, có thể sử dụng Command Prompt:

```cmd
.venv\Scripts\activate.bat
```

### Bước 3. Cài đặt thư viện

```powershell
python -m pip install --upgrade pip

pip install -r server/requirements.txt
```

Khi phát triển Agent:

```powershell
pip install -r agent/requirements.txt
```

### Bước 4. Khởi tạo dữ liệu

```powershell
python -m server.seed
```

Lệnh này tạo dữ liệu mẫu và tài khoản demo theo cấu hình seed của dự án.

### Bước 5. Khởi chạy FastAPI

Đặt biến môi trường cùng khóa HMAC với Agent (nếu chạy thử nghiệm cục bộ):

```powershell
$env:OGK_ENV = "dev"
$env:OGK_POLICY_SECRET = "openguard-dev-policy-secret-2026"
uvicorn server.main:app --host 127.0.0.1 --port 8000 --reload
```

Server mặc định hoạt động tại:

```text
http://127.0.0.1:8000
```

### Bước 6. Truy cập Dashboard

Dashboard:

```text
http://127.0.0.1:8000/dashboard/
```

Browser Test Mode:

```text
http://127.0.0.1:8000/dashboard/child-test.html
```

API Documentation:

```text
http://127.0.0.1:8000/docs
```

### 8.1. Cài đặt và chạy OGK-Agent trên Windows

Chạy trên **PowerShell với quyền Administrator** (từ thư mục gốc dự án sau khi đã kích hoạt `.venv` và cài `agent/requirements.txt`):

#### Bước 1. Cấu hình biến môi trường

Đặt `OGK_POLICY_SECRET` **trùng khớp hoàn toàn** với cửa sổ đang chạy Server:

```powershell
$env:OGK_ENV = "dev"
$env:OGK_POLICY_SECRET = "openguard-dev-policy-secret-2026"
```

> **Lưu ý:** Trên Windows đã cài `pywin32`, Agent tự bảo vệ khóa cục bộ bằng DPAPI. Nếu chạy trên môi trường không dùng DPAPI, đặt thêm khóa 32-byte dạng base64url:
> ```powershell
> $env:OGK_AGENT_ENCRYPTION_KEY = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="
> ```

#### Bước 2. Ghép đôi thiết bị với Server

Mở Dashboard phụ huynh → tạo hồ sơ trẻ → bấm tạo mã ghép đôi 8 ký tự (hạn 10 phút).

Chạy Agent ở chế độ giao diện người dùng (hiển thị khay hệ thống):

```powershell
python -m agent.main
```

#### Bước 3. Cài đặt chạy như Windows Service (`LocalSystem`)

```powershell
python -m agent.core.windows_service install
python -m agent.core.windows_service start
```

Để kiểm tra, dừng hoặc gỡ dịch vụ:

```powershell
python -m agent.core.windows_service stop
python -m agent.core.windows_service remove
```

#### Bước 4. Trỏ DNS Windows về Proxy cục bộ `127.0.0.1`

Để DNS Proxy của Agent lọc tên miền và cưỡng chế SafeSearch (bao gồm `google.com.vn` và chặn lọt truy vấn IPv6 `AAAA`), mở PowerShell (Administrator) và đặt DNS cho card mạng đang dùng (thay `"Wi-Fi"` bằng tên card mạng thực tế từ lệnh `Get-NetAdapter`):

```powershell
Set-DnsClientServerAddress -InterfaceAlias "Wi-Fi" -ServerAddresses ("127.0.0.1")
ipconfig /flushdns
```

Khi ngừng thử nghiệm, khôi phục về DNS tự động (DHCP):

```powershell
Set-DnsClientServerAddress -InterfaceAlias "Wi-Fi" -ResetServerAddresses
ipconfig /flushdns
```

## 9. Tài khoản demo

Sau khi chạy `python -m server.seed` thành công:

| Vai trò | Username | Password |
|---|---|---|
| Phụ huynh | `parent_demo` | `ParentDemo1` |
| Trẻ | `child_demo` | `ChildDemo1` |

Các tài khoản trên chỉ dùng cho mục đích kiểm thử. Không sử dụng mật khẩu demo khi triển khai thực tế.

## 10. Cấu hình bảo mật

Hệ thống sử dụng các biến môi trường để quản lý thông tin bí mật.

Các biến quan trọng:

| Biến | Mục đích |
|---|---|
| `OGK_POLICY_SECRET` | Bí mật ký và xác minh HMAC của chính sách |
| `OGK_AGENT_ENCRYPTION_KEY` | Khóa mã hóa dữ liệu Agent khi sử dụng cơ chế khóa qua môi trường |
| `OGK_DATA_ENCRYPTION_KEY` | Dự kiến dùng cho cơ chế mã hóa dữ liệu Server khi được tích hợp đầy đủ |

Ví dụ tạo khóa ngẫu nhiên cho môi trường thử nghiệm:

```powershell
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

Cần lưu khóa an toàn và sử dụng nhất quán giữa các lần chạy.

Không commit các khóa bảo mật vào Git repository.

Trên Windows, Agent có thể sử dụng DPAPI để bảo vệ khóa mã hóa cục bộ theo cấu hình triển khai.

## 11. Kiểm thử

Dự án sử dụng Pytest để kiểm thử các module và luồng hoạt động.

Chạy toàn bộ test:

```powershell
$env:OGK_AGENT_ENCRYPTION_KEY = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="
python -m pytest -v
```

Chạy với kết quả ngắn:

```powershell
python -m pytest -q
```

Chạy một nhóm test cụ thể:

```powershell
python -m pytest tests/test_auth.py -v

python -m pytest tests/test_event.py -v

python -m pytest tests/test_policy.py -v

python -m pytest tests/test_integration.py -v
```

Các nhóm kiểm thử tập trung vào:

- Authentication và session.
- Enrollment và quản lý thiết bị.
- Event processing.
- Policy management.
- Dashboard security.
- DNS classification.
- Agent và IPC.
- Luồng tích hợp Client–Server.

Kết quả test cần được cập nhật theo phiên bản mã nguồn thực tế tại thời điểm nộp.

## 12. Bảo mật và quyền riêng tư

OpenGuard Kids tuân thủ nguyên tắc minh bạch với trẻ và tối thiểu hóa dữ liệu.

### Nguyên tắc thu thập dữ liệu

Hệ thống chỉ hướng đến việc ghi nhận:

- Tên ứng dụng.
- Tên miền.
- Thời lượng sử dụng.
- Dấu thời gian.
- Trạng thái chính sách và hoạt động liên quan.

Không chủ động thu thập:

- Nội dung tin nhắn.
- Nội dung email.
- Nội dung tài liệu cá nhân.
- Phím gõ.
- Ảnh chụp màn hình.

### Nguyên tắc minh bạch

- Giao diện dành cho trẻ hiển thị thông tin về dữ liệu được ghi nhận.
- Agent có giao diện thông báo và biểu tượng hiển thị khi hoạt động.
- Trẻ có thể xem thông tin hoạt động của mình.
- Các thao tác quản lý quan trọng được ghi nhận trong audit log.

### Nguyên tắc bảo mật

- Mật khẩu được băm bằng Scrypt.
- Session sử dụng cookie có các thuộc tính bảo vệ.
- Các thao tác ghi được bảo vệ bằng CSRF.
- Token thiết bị có thời hạn và cơ chế thu hồi.
- Chính sách sử dụng được bảo vệ bằng HMAC.
- Dữ liệu nhạy cảm đang được triển khai cơ chế mã hóa AES-GCM.

Không sử dụng sản phẩm để giám sát bí mật, theo dõi người khác hoặc thu thập dữ liệu ngoài phạm vi được cho phép.

## 13. Giới hạn hiện tại

OpenGuard Kids đang trong quá trình hoàn thiện và kiểm thử.

Một số giới hạn cần lưu ý:

- Browser Test Mode không thay thế cơ chế giám sát toàn bộ thiết bị.
- DNS Proxy chỉ kiểm soát ở tầng phân giải tên miền, không tự phân tích nội dung HTTPS.
- DoH, DoT, VPN và các phương thức thay đổi môi trường mạng cần được đánh giá riêng.
- Một số chức năng Windows Service, DNS enforcement, ACL và khả năng phục hồi cần được kiểm thử trên Windows thực tế.
- Các cơ chế bảo mật như AES-GCM phía Server và Certificate Pinning phải được hoàn thiện và kiểm chứng trước khi triển khai thực tế.

Dự án hiện hướng đến môi trường học tập, thử nghiệm và nghiên cứu; chưa được xác nhận là sản phẩm bảo mật thương mại hoặc hệ thống kiểm soát trẻ em đạt chứng nhận.

## 14. Tài liệu dự án

Các tài liệu liên quan được lưu trong thư mục `docs/`:

| Tài liệu | Nội dung |
|---|---|
| `BaoCao.docx` | Báo cáo chính của đồ án |
| `BaoCaoKyThuatMang.pdf` | Báo cáo kỹ thuật M1–M6 |
| `PRIVACY.md` | Chính sách dữ liệu và quyền riêng tư |
| `THREATMODEL.md` | Phân tích mối đe dọa theo STRIDE |

## 15. Định hướng phát triển

Các hướng phát triển tiếp theo:

1. Hoàn thiện cơ chế giám sát và thực thi chính sách trên Windows.
2. Hoàn thiện DNS Proxy và phân loại website.
3. Hoàn thiện mã hóa dữ liệu và quản lý khóa.
4. Hoàn thiện TLS và Certificate Pinning.
5. Hoàn thiện phân quyền và bảo vệ dữ liệu.
6. Kiểm thử khả năng chịu lỗi và hiệu năng.
7. Hoàn thiện tài liệu kỹ thuật và video demo.

## 16. Tác giả

**Đồ án môn học:** Xây dựng ứng dụng hỗ trợ quản lý việc sử dụng máy tính của trẻ em.

**Tên dự án:** OpenGuard Kids.

**Lớp:** `25CTT1`.

**Nhóm sinh viên thực hiện:**
- Dương Tấn An — MSSV: `25120014`
- Nguyễn Thành An — MSSV: `25120015`
- Đinh Quý Thiện Minh — MSSV: `25120482`

**Đơn vị:** Khoa Công nghệ Thông tin – Trường Đại học Khoa học Tự nhiên, ĐHQG-HCM.

**Repository:** https://github.com/antshotaa/QuanLyMayTinhTreEm

---

*OpenGuard Kids – Đồng hành cùng trẻ trong môi trường số an toàn và minh bạch.*
