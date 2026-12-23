# MÔ HÌNH MỐI ĐE DỌA (STRIDE) VÀ CHECKLIST BẢO MẬT – OPENGUARD KIDS

## 1. Giới thiệu

### 1.1. Mục đích

Tài liệu này phân tích các rủi ro bảo mật và quyền riêng tư trong hệ thống OpenGuard Kids, bao gồm OGK-Agent, OGK-Server và Dashboard.

Mục tiêu là xác định những mối đe dọa có thể ảnh hưởng đến:

- Tính bảo mật của tài khoản và dữ liệu.
- Tính toàn vẹn của chính sách quản lý.
- Tính sẵn sàng của Agent và Server.
- Quyền riêng tư của trẻ.
- Khả năng chống lạm dụng sản phẩm để theo dõi trái phép.

Tài liệu sử dụng mô hình STRIDE để phân loại mối đe dọa và tham chiếu OWASP Application Security Verification Standard (ASVS) để xây dựng checklist kiểm tra bảo mật phù hợp với phạm vi đồ án.

### 1.2. Phạm vi hệ thống

OpenGuard Kids có ba thành phần chính:

| Thành phần | Trách nhiệm | Tài sản cần bảo vệ |
|---|---|---|
| OGK-Agent | Thu thập sự kiện, thực thi chính sách, quản lý DNS và thời gian sử dụng | Token, Event Queue, Policy Cache, dữ liệu cục bộ |
| OGK-Server | Xác thực, quản lý thiết bị, tiếp nhận sự kiện và cung cấp API | Tài khoản, token, dữ liệu trẻ, policy, audit log |
| Dashboard | Giao diện quản lý của phụ huynh và giao diện minh bạch dành cho trẻ | Phiên đăng nhập, quyền truy cập, dữ liệu báo cáo |

### 1.3. Tài sản cần bảo vệ

| Tài sản | Nguy cơ nếu bị xâm phạm |
|---|---|
| Tài khoản phụ huynh | Kẻ tấn công có thể thay đổi chính sách hoặc truy cập dữ liệu trẻ |
| Access token và Refresh token | Thiết bị giả mạo có thể gửi request tới Server |
| Device fingerprint và pairing code | Có thể bị lợi dụng để giả mạo hoặc chiếm quyền ghép đôi |
| Policy và Policy Cache | Có thể bị sửa đổi để vô hiệu hóa các giới hạn |
| Event và Daily Statistics | Có thể làm lộ lịch sử sử dụng máy tính của trẻ |
| Audit Logs | Có thể bị sửa hoặc xóa để che giấu hành động |
| Khóa AES và HMAC | Có thể làm lộ dữ liệu hoặc cho phép giả mạo chính sách |
| Windows Service và cấu hình Agent | Có thể bị vô hiệu hóa hoặc thay đổi trái phép |

## 2. Phân tích mối đe dọa theo STRIDE

STRIDE gồm sáu nhóm:

| Ký hiệu | Nhóm | Ý nghĩa |
|---|---|---|
| S | Spoofing | Giả mạo danh tính |
| T | Tampering | Thay đổi dữ liệu trái phép |
| R | Repudiation | Phủ nhận hành động |
| I | Information Disclosure | Tiết lộ thông tin |
| D | Denial of Service | Từ chối dịch vụ |
| E | Elevation of Privilege | Leo thang đặc quyền |

### 2.1. Danh sách mối đe dọa

#### T1. Giả mạo Agent hoặc chiếm quyền sử dụng thiết bị

- **STRIDE:** Spoofing.
- **Kịch bản:** Kẻ tấn công lấy được access token hoặc refresh token của một thiết bị và sử dụng chúng để giả mạo Agent hợp lệ, gửi sự kiện hoặc yêu cầu tới Server.
- **Tài sản bị ảnh hưởng:** Token, định danh thiết bị, dữ liệu sự kiện.
- **Tác động:** Dữ liệu giả được ghi nhận, lệnh trái phép được gửi hoặc thiết bị khác bị sử dụng dưới danh nghĩa thiết bị hợp lệ.
- **Biện pháp giảm thiểu:**
  - Access token có thời hạn ngắn.
  - Refresh token được gắn với `device_id`.
  - Server lưu token dưới dạng SHA-256 hash.
  - Refresh token phải được xoay vòng và token cũ không được tái sử dụng.
  - Hỗ trợ thu hồi token khi thiết bị bị gỡ hoặc bị mất.
  - Sử dụng HTTPS và xác minh chứng chỉ khi Agent kết nối Server.
- **File liên quan:** `server/auth.py`, `server/enroll.py`, `agent/api/client.py`.
- **Trạng thái:** Đã có cơ chế xác thực và token; cần kiểm thử đầy đủ việc thu hồi và giả mạo thiết bị.

#### T2. Sửa đổi chính sách quản lý trái phép

- **STRIDE:** Tampering.
- **Kịch bản:** Kẻ tấn công thay đổi nội dung policy trên đường truyền hoặc sửa dữ liệu Policy Cache trên máy trẻ nhằm xóa giới hạn thời gian, bỏ danh sách chặn hoặc thay đổi lịch sử dụng.
- **Tài sản bị ảnh hưởng:** Policy, Policy Cache, chính sách quản lý thiết bị.
- **Tác động:** Agent áp dụng chính sách sai lệch hoặc chấp nhận cấu hình không được phụ huynh cho phép.
- **Biện pháp giảm thiểu:**
  - Mỗi policy có phiên bản riêng.
  - Server ký policy bằng HMAC.
  - Agent xác minh chữ ký trước khi áp dụng policy.
  - Dữ liệu Policy Cache được bảo vệ bằng AES-GCM.
  - Secret HMAC được lấy từ biến môi trường, không hardcode trong source code.
  - Agent từ chối policy có chữ ký hoặc cấu trúc không hợp lệ.
- **File liên quan:** `server/policy.py`, `server/routes.py`, `agent/enforcement/policy_enforcer.py`, `agent/security/crypto.py`.
- **Trạng thái:** Đã có HMAC và cơ chế mã hóa Policy Cache theo phần triển khai hiện tại; cần kiểm thử các trường hợp sửa policy và sai chữ ký.

#### T3. Phủ nhận hành động thay đổi chính sách

- **STRIDE:** Repudiation.
- **Kịch bản:** Một tài khoản có quyền thay đổi chính sách nhưng sau đó phủ nhận hành động đã thực hiện. Kẻ tấn công cũng có thể cố gắng sửa hoặc xóa nhật ký để che giấu lịch sử thay đổi.
- **Tài sản bị ảnh hưởng:** Audit Logs, lịch sử chính sách, thông tin người thực hiện.
- **Tác động:** Không thể xác định chính xác ai đã thay đổi chính sách, thay đổi nội dung gì và thời điểm thực hiện.
- **Biện pháp giảm thiểu:**
  - Ghi nhận `actor_id` và `actor_role`.
  - Ghi nhận thời gian và địa chỉ IP của request.
  - Lưu giá trị cũ và giá trị mới khi thay đổi chính sách.
  - Giới hạn quyền truy cập và sửa đổi audit log.
  - Bảo vệ dữ liệu audit nhạy cảm bằng mã hóa.
  - Cho phép phụ huynh và trẻ xem lịch sử thay đổi theo phạm vi quyền được cấp.
- **File liên quan:** `server/routes.py`, `server/database.py`, `server/auth.py`.
- **Trạng thái:** Đã có Audit Log; cần rà soát mức độ đầy đủ của old value, new value, IP và khả năng chống sửa/xóa log.

#### T4. Rò rỉ dữ liệu và lịch sử sử dụng của trẻ

- **STRIDE:** Information Disclosure.
- **Kịch bản:** Kẻ tấn công truy cập file SQLite, database Server hoặc token lưu cục bộ để đọc tên ứng dụng, tên miền, thời gian sử dụng và các thông tin liên quan đến trẻ.
- **Tài sản bị ảnh hưởng:** Events, Daily Statistics, Policy Cache, Audit Logs, thông tin xác thực.
- **Tác động:** Tiết lộ thói quen sử dụng máy tính, dữ liệu cá nhân hoặc thông tin liên quan đến gia đình.
- **Biện pháp giảm thiểu:**
  - Áp dụng nguyên tắc tối thiểu hóa dữ liệu.
  - Không lưu URL đầy đủ, nội dung tin nhắn, phím gõ hoặc ảnh chụp màn hình.
  - Sử dụng Scrypt để bảo vệ mật khẩu.
  - Sử dụng AES-GCM cho các trường dữ liệu nhạy cảm khi lưu trữ.
  - Sử dụng DPAPI để bảo vệ khóa Agent trên Windows.
  - Thiết lập Windows ACL cho thư mục dữ liệu cục bộ.
  - Giới hạn thời hạn lưu dữ liệu hoạt động và hỗ trợ xóa dữ liệu theo yêu cầu.
- **File liên quan:** `server/database.py`, `server/events.py`, `agent/storage/crypto.py`, `agent/storage/local_store.py`, `docs/PRIVACY.md`.
- **Trạng thái:** Đã bổ sung mã hóa token, Event Queue và Policy Cache phía Agent theo tiến độ hiện tại; mã hóa toàn bộ dữ liệu nhạy cảm phía Server và xác minh ACL cần được kiểm thử riêng.

#### T5. Tấn công từ chối dịch vụ hoặc làm gián đoạn hệ thống

- **STRIDE:** Denial of Service.
- **Kịch bản:** Kẻ tấn công gửi số lượng lớn request đăng nhập, gửi Events liên tục, gửi payload quá lớn hoặc tạo nhiều kết nối WebSocket nhằm làm Server quá tải.
- **Tài sản bị ảnh hưởng:** FastAPI Server, SQLite, Agent, WebSocket.
- **Tác động:** Người dùng không đăng nhập được, Agent không đồng bộ được chính sách hoặc hệ thống không tiếp nhận được sự kiện.
- **Biện pháp giảm thiểu:**
  - Giới hạn số lần đăng nhập sai.
  - Áp dụng Rate Limiting theo IP.
  - Kiểm tra kích thước và cấu trúc payload.
  - Giới hạn số lượng Event trong một batch.
  - Giới hạn kích thước thông điệp WebSocket.
  - Xử lý lỗi mạng và reconnect có thời gian chờ tăng dần.
  - Duy trì dữ liệu cục bộ khi Server không hoạt động.
- **File liên quan:** `server/auth.py`, `server/routes.py`, `agent/api/client.py`, `agent/api/command_listener.py`.
- **Trạng thái:** Đã có cơ chế khóa đăng nhập, Rate Limiting và xử lý offline; cần kiểm thử tải và mở rộng giới hạn cho tất cả API nhạy cảm.

#### T6. Leo thang đặc quyền trên Windows

- **STRIDE:** Elevation of Privilege.
- **Kịch bản:** Tài khoản Windows của trẻ cố thay đổi file cấu hình, đọc khóa mã hóa, dừng Windows Service hoặc sửa database cục bộ để vô hiệu hóa cơ chế kiểm soát.
- **Tài sản bị ảnh hưởng:** Windows Service, khóa AES, cấu hình Agent, Local Database.
- **Tác động:** Agent bị vô hiệu hóa, dữ liệu bị thay đổi hoặc chính sách quản lý bị vượt qua.
- **Biện pháp giảm thiểu:**
  - Tài khoản Windows của trẻ không thuộc nhóm Administrators.
  - Windows Service chạy dưới `LocalSystem` theo thiết kế.
  - Thư mục `%ProgramData%\OpenGuardKids` chỉ cấp quyền ghi cho SYSTEM và Administrators.
  - Khóa AES được bảo vệ bằng DPAPI.
  - Tray UI giao tiếp với Service qua IPC.
  - Không để tài khoản trẻ có quyền ghi trực tiếp vào dữ liệu và cấu hình nhạy cảm của Service.
- **File liên quan:** `agent/core/windows_service.py`, `agent/config.py`, `agent/storage/local_store.py`, `agent/windows_security.py`.
- **Trạng thái:** Đã có thiết kế và một số cơ chế hỗ trợ; cần xác minh Windows ACL, tài khoản và Service trên Windows thực tế.

#### T7. Chính trẻ cố ý vượt qua cơ chế kiểm soát

- **STRIDE:** Tampering / Elevation of Privilege.
- **Kịch bản:** Trẻ chủ động tìm cách vượt qua chính sách bằng cách đổi tên ứng dụng, thay đổi DNS, sử dụng DoH/DoT, VPN hoặc thay đổi cấu hình hệ thống.
- **Tài sản bị ảnh hưởng:** DNS Proxy, Process Monitor, Policy Enforcer, bộ đếm thời gian.
- **Tác động:** Trẻ có thể truy cập nội dung bị hạn chế hoặc kéo dài thời gian sử dụng vượt hạn mức.
- **Biện pháp giảm thiểu:**
  - Nhận diện ứng dụng bằng tên tiến trình kết hợp SHA-256 của file thực thi.
  - Sử dụng DNS Proxy cục bộ để kiểm tra tên miền.
  - Quản lý các danh sách website theo nhóm độ tuổi.
  - Kiểm tra và thiết lập chính sách trình duyệt phù hợp.
  - Kiểm tra quyền thay đổi DNS và cấu hình Windows.
  - Sử dụng monotonic clock để hạn chế ảnh hưởng từ việc chỉnh giờ hệ thống.
  - Ghi nhận hành vi bất thường để phục vụ kiểm toán.
- **File liên quan:** `agent/monitor/process_monitor.py`, `agent/enforcement/policy_enforcer.py`, `agent/network/dns_proxy.py`, `agent/monitor/usage_tracker.py`.
- **Trạng thái:** Đã có các module kiểm soát; hiệu quả chống vượt rào phải được đánh giá qua bộ kiểm thử thực tế M3.

#### T8. Sản phẩm bị lạm dụng làm phần mềm theo dõi bí mật (Stalkerware)

- **STRIDE:** Information Disclosure / Repudiation; tình huống lạm dụng quyền được xem xét bổ sung dưới góc độ kiểm soát truy cập.
- **Kịch bản:** Một người dùng cài đặt hoặc cấu hình hệ thống nhằm theo dõi hoạt động máy tính của người lớn hoặc người khác mà không có sự đồng ý hợp pháp.
- **Tài sản bị ảnh hưởng:** Quyền riêng tư, thông tin hoạt động, dữ liệu cá nhân và sự minh bạch của sản phẩm.
- **Tác động:** Xâm phạm quyền riêng tư, sử dụng sai mục đích và gây tổn hại cho người bị theo dõi.
- **Biện pháp giảm thiểu:**
  - Không triển khai chế độ chạy ẩn.
  - Không sử dụng rootkit hoặc kỹ thuật chống gỡ kiểu mã độc.
  - Không ghi lại phím gõ, nội dung tin nhắn, email hoặc ảnh chụp màn hình.
  - Hiển thị biểu tượng Tray khi Agent hoạt động.
  - Có thông báo khi Agent khởi động.
  - Cung cấp màn hình minh bạch về dữ liệu được ghi nhận.
  - Việc ghép đôi thiết bị phải được thực hiện trong quy trình có sự đồng ý của phụ huynh.
  - Nếu không thể duy trì giao diện minh bạch theo thiết kế, Agent phải dừng thay vì tiếp tục chạy ẩn.
- **File liên quan:** `agent/ui/tray_app.py`, `agent/core/agent.py`, `agent/ipc.py`, `server/enroll.py`, `docs/PRIVACY.md`.
- **Trạng thái:** Nguyên tắc minh bạch đã được đưa vào thiết kế; cần kiểm chứng hành vi thực tế khi Tray không thể hiển thị và khi Windows Service khởi chạy.

#### T9. Giả mạo hoặc sử dụng lại mã ghép đôi và sự kiện

- **STRIDE:** Spoofing / Tampering.
- **Kịch bản:** Kẻ tấn công cố sử dụng lại pairing code đã hết hạn hoặc đã sử dụng, giả mạo yêu cầu ghép đôi hoặc gửi lại Event cũ để làm sai lệch số liệu thống kê.
- **Tài sản bị ảnh hưởng:** Pairing code, Device fingerprint, Event records và dữ liệu thống kê.
- **Tác động:** Thiết bị không hợp lệ được ghép đôi hoặc số liệu hoạt động bị đếm trùng.
- **Biện pháp giảm thiểu:**
  - Pairing code có độ dài 8 ký tự và hết hạn sau 10 phút.
  - Pairing code chỉ được sử dụng một lần.
  - Kiểm tra device fingerprint khi enrollment.
  - Lưu khóa chống trùng cho Event.
  - Kiểm tra quyền sở hữu trước khi gắn thiết bị với hồ sơ trẻ.
  - Ghi nhận các lần ghép đôi và thu hồi bất thường.
- **File liên quan:** `server/enroll.py`, `server/auth.py`, `server/events.py`, `server/database.py`.
- **Trạng thái:** Đã có cơ chế enrollment và chống trùng sự kiện; cần kiểm thử thêm tình huống pairing code bị sử dụng lại và request giả mạo.

## 3. Đánh giá rủi ro

Mức độ rủi ro được đánh giá định tính dựa trên khả năng xảy ra và mức ảnh hưởng.

| Mối đe dọa | Khả năng | Mức ảnh hưởng | Mức rủi ro | Ưu tiên |
|---|---|---|---|---|
| T1 – Giả mạo Agent | Trung bình | Cao | Cao | Cao |
| T2 – Sửa đổi Policy | Trung bình | Cao | Cao | Cao |
| T3 – Phủ nhận hành động | Trung bình | Trung bình | Trung bình | Trung bình |
| T4 – Rò rỉ dữ liệu trẻ | Trung bình | Rất cao | Rất cao | Rất cao |
| T5 – Từ chối dịch vụ | Trung bình | Cao | Cao | Cao |
| T6 – Leo thang đặc quyền Windows | Trung bình | Cao | Cao | Cao |
| T7 – Trẻ vượt qua kiểm soát | Cao | Trung bình | Cao | Cao |
| T8 – Lạm dụng thành stalkerware | Thấp đến trung bình | Rất cao | Cao | Rất cao |
| T9 – Giả mạo enrollment/Event | Trung bình | Cao | Cao | Cao |

Đây là đánh giá định tính của nhóm, không phải kết quả đo xác suất tấn công thực tế. Mức rủi ro cần được cập nhật khi có kết quả kiểm thử và thay đổi kiến trúc.

## 4. Biện pháp bảo vệ tổng thể

### 4.1. Xác thực và quản lý phiên

- Sử dụng Scrypt với salt ngẫu nhiên để bảo vệ mật khẩu.
- Mật khẩu có độ dài tối thiểu 10 ký tự.
- Khóa đăng nhập tạm thời 15 phút sau 5 lần nhập sai liên tiếp.
- Giới hạn tần suất request theo IP.
- Cookie sử dụng HttpOnly, Secure khi chạy HTTPS và SameSite=Lax.
- Session có thời hạn tối đa 12 giờ.
- Logout phải thu hồi session ở phía Server.
- Các thao tác ghi sử dụng cơ chế chống CSRF.

### 4.2. Bảo vệ kênh truyền

- Agent kết nối máy chủ từ xa qua HTTPS.
- Sử dụng TLS tối thiểu phiên bản 1.2.
- Agent xác minh chứng chỉ và hostname.
- Certificate Pinning sử dụng giá trị SPKI SHA-256 đã cấu hình.
- WebSocket sử dụng xác thực và kiểm tra chứng chỉ tương ứng.
- Từ chối kết nối khi chứng chỉ không thỏa mãn chính sách xác minh.

Các yêu cầu này chỉ được đánh dấu hoàn thành sau khi kiểm thử certificate hợp lệ, certificate không hợp lệ và trường hợp pin không khớp.

### 4.3. Bảo vệ dữ liệu lưu trữ

- Mật khẩu được băm bằng Scrypt.
- Token Server được lưu dạng SHA-256 hash.
- Token Agent, Event Queue và Policy Cache được bảo vệ bằng AES-GCM theo triển khai cục bộ.
- Khóa AES không hardcode trong source code.
- Khóa Agent trên Windows được bảo vệ bằng DPAPI.
- Dữ liệu nhạy cảm phía Server phải được mã hóa AES-GCM theo thiết kế triển khai.
- Các trường dữ liệu cần được kiểm tra sau migration để bảo đảm không còn plaintext ngoài chủ đích.

### 4.4. Kiểm soát truy cập

Hệ thống có ba vai trò:

- `parent`: quản lý hồ sơ trẻ và thiết bị thuộc gia đình mình.
- `child-view`: chỉ được xem dữ liệu của hồ sơ trẻ được liên kết.
- `admin`: thực hiện các nhiệm vụ quản trị được cấp quyền, không mặc định được truy cập báo cáo riêng tư của gia đình.

Mọi API phải kiểm tra quyền sở hữu tài nguyên ở Backend. Không xem việc ẩn thành phần giao diện là biện pháp chống IDOR.

### 4.5. Bảo vệ môi trường Windows

- Tài khoản Windows của trẻ phải là tài khoản tiêu chuẩn, không thuộc nhóm Administrators.
- Windows Service chạy theo thiết kế và được phân tách khỏi giao diện người dùng.
- Thư mục dữ liệu Agent chỉ cho phép SYSTEM và Administrators được ghi.
- Tray UI phải hiển thị rõ trạng thái Agent.
- Nếu không đảm bảo được yêu cầu minh bạch, Agent phải dừng hoạt động.
- Các thao tác dừng, khởi động lại và cài đặt Service phải được thực hiện thông qua cơ chế được cho phép.

## 5. Checklist đối chiếu OWASP ASVS

Checklist này sử dụng các nhóm yêu cầu liên quan đến phạm vi đồ án. Đây là hoạt động tự đánh giá kỹ thuật