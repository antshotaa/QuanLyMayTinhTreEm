# QUYỀN RIÊNG TƯ VÀ MINH BẠCH DỮ LIỆU – OPENGUARD KIDS

## 1. Mục đích và phạm vi

OpenGuard Kids là công cụ hỗ trợ phụ huynh đồng hành cùng trẻ trong quá trình sử dụng máy tính an toàn. Hệ thống được thiết kế theo nguyên tắc minh bạch, tối thiểu hóa dữ liệu và bảo vệ quyền riêng tư, không phải phần mềm theo dõi bí mật.

Tài liệu này mô tả các loại dữ liệu mà OpenGuard Kids xử lý, mục đích thu thập, thời hạn lưu trữ, đối tượng được phép truy cập và các biện pháp bảo vệ tương ứng.

Hệ thống gồm ba thành phần:

- **OGK-Agent:** Chạy trên máy Windows của trẻ, thu thập siêu dữ liệu sử dụng cần thiết, thực thi chính sách và đồng bộ dữ liệu.
- **OGK-Server:** Xác thực người dùng, quản lý thiết bị, tiếp nhận sự kiện, lưu trữ và tổng hợp báo cáo.
- **Dashboard:** Cung cấp giao diện quản lý cho phụ huynh và giao diện minh bạch để trẻ xem hoạt động của mình.

## 2. Bảng dữ liệu – Mục đích – Thời hạn – Người được xem

Quy ước:
- **Phụ huynh:** Người sở hữu hồ sơ trẻ tương ứng.
- **Trẻ:** Người sử dụng tài khoản `child-view`, chỉ được xem dữ liệu thuộc hồ sơ được liên kết.
- **Hệ thống:** Các thành phần Backend, Agent và dịch vụ xác thực được phép xử lý dữ liệu.
- **Admin:** Quản trị viên hệ thống, chỉ được truy cập những chức năng quản trị được cấp phép; không mặc định có quyền xem báo cáo hoạt động của gia đình.

### 2.1. Dữ liệu tài khoản và xác thực

| Trường / Loại dữ liệu | Mục đích sử dụng | Thời hạn lưu | Ai xem được |
|---|---|---|---|
| `username` | Định danh tài khoản khi đăng nhập | Đến khi tài khoản bị xóa | Chủ tài khoản, hệ thống |
| `password_hash` | Xác minh mật khẩu mà không lưu mật khẩu gốc | Đến khi đổi mật khẩu hoặc xóa tài khoản | Chỉ hệ thống xác thực |
| `role` | Phân biệt quyền `parent`, `child-view`, `admin` | Theo vòng đời tài khoản | Chủ tài khoản, hệ thống |
| `linked_child_id` | Liên kết tài khoản trẻ với hồ sơ trẻ tương ứng | Theo thời gian liên kết tài khoản | Phụ huynh liên quan, hệ thống |
| `failed_attempts` | Theo dõi số lần đăng nhập thất bại để chống dò mật khẩu | Trong thời gian bảo vệ tài khoản; đặt lại sau đăng nhập thành công | Chỉ hệ thống |
| `locked_until` | Xác định thời điểm kết thúc khóa đăng nhập tạm thời | Đến khi hết thời gian khóa hoặc được đặt lại | Chỉ hệ thống |
| Session token | Duy trì phiên đăng nhập | Tối đa 12 giờ hoặc đến khi thu hồi | Trình duyệt và hệ thống xác thực |
| CSRF token | Chống giả mạo yêu cầu từ trình duyệt | Theo vòng đời phiên | Trình duyệt và hệ thống xác thực |

Mật khẩu gốc không được lưu trong database. Hệ thống sử dụng Scrypt với salt ngẫu nhiên để tạo password hash.

### 2.2. Dữ liệu trẻ và thiết bị

| Trường / Loại dữ liệu | Mục đích sử dụng | Thời hạn lưu | Ai xem được |
|---|---|---|---|
| `child_id` | Định danh hồ sơ trẻ | Theo vòng đời hồ sơ | Phụ huynh liên quan, hệ thống |
| `parent_id` | Xác định phụ huynh sở hữu hồ sơ trẻ | Theo vòng đời hồ sơ | Phụ huynh liên quan, hệ thống |
| Thông tin hồ sơ trẻ | Quản lý hồ sơ và liên kết tài khoản | Đến khi hồ sơ bị xóa | Phụ huynh liên quan, trẻ theo quyền được cấp |
| `device_id` | Định danh máy tính đã ghép đôi | Theo vòng đời thiết bị; có thể giữ thông tin kiểm toán sau khi thu hồi | Phụ huynh sở hữu, hệ thống |
| Device fingerprint | Nhận diện thiết bị trong quá trình ghép đôi, hạn chế ghép đôi giả mạo | Trong thời gian cần thiết cho vòng đời ghép đôi | Chỉ hệ thống |
| Pairing code | Xác thực quá trình ghép đôi thiết bị | Tối đa 10 phút | Phụ huynh tạo mã và hệ thống |
| `revoked_at` | Ghi nhận thời điểm thiết bị bị thu hồi | Theo thời hạn lưu nhật ký và vòng đời thiết bị | Phụ huynh sở hữu, hệ thống |

Pairing code chỉ hiển thị cho phụ huynh khi tạo. Hệ thống không có nhu cầu lưu mã ghép đôi dạng rõ lâu dài. Device fingerprint cần được bảo vệ bằng cơ chế HMAC hoặc cơ chế bảo vệ tương đương.

### 2.3. Dữ liệu hoạt động của trẻ

Lược đồ sự kiện của hệ thống chỉ sử dụng các trường cần thiết cho việc quản lý hoạt động.

| Trường | Mục đích sử dụng | Thời hạn lưu | Ai xem được |
|---|---|---|---|
| `ts` | Ghi nhận thời điểm phát sinh sự kiện, tính thời lượng và lập báo cáo | 90 ngày | Phụ huynh, trẻ |
| `device_id` | Xác định thiết bị phát sinh sự kiện | Theo thời hạn của sự kiện và vòng đời thiết bị | Phụ huynh sở hữu, hệ thống |
| `child_id` | Liên kết sự kiện với hồ sơ trẻ | Theo thời hạn của sự kiện và vòng đời hồ sơ | Phụ huynh liên quan, hệ thống |
| `type` | Xác định loại hoạt động được ghi nhận | 90 ngày | Phụ huynh, trẻ |
| `subject` | Ghi tên ứng dụng hoặc tên miền liên quan đến hoạt động | 90 ngày | Phụ huynh, trẻ |
| `duration_sec` | Tính thời gian sử dụng thực tế và tổng hợp thống kê | 90 ngày | Phụ huynh, trẻ |
| `policy_id` | Xác định chính sách áp dụng khi sự kiện phát sinh | 90 ngày cùng sự kiện | Phụ huynh, trẻ theo phạm vi minh bạch |

Các loại sự kiện được hỗ trợ gồm:

- `app_start`
- `app_stop`
- `domain_query`
- `blocked_app`
- `blocked_domain`
- `quota_warning`
- `locked`
- `unlock_request`
- `override_granted`

Đối với tên miền, hệ thống chỉ lưu tên miền cần thiết cho việc phân loại và thống kê, không lưu URL đầy đủ, query string hoặc nội dung trang web.

Đối với ứng dụng, hệ thống chỉ ghi nhận tên ứng dụng và thông tin nhận diện cần thiết, không đọc nội dung tài liệu hoặc hoạt động bên trong ứng dụng.

### 2.4. Dữ liệu thống kê và chính sách

| Trường / Loại dữ liệu | Mục đích sử dụng | Thời hạn lưu | Ai xem được |
|---|---|---|---|
| `daily_stats` | Tổng hợp thời lượng, số lượt sử dụng theo ngày | 90 ngày | Phụ huynh, trẻ |
| Thống kê theo tuần | Tổng hợp thời gian sử dụng và hoạt động trong tuần | 90 ngày theo dữ liệu thống kê | Phụ huynh, trẻ |
| Top ứng dụng | Xác định các ứng dụng được sử dụng nhiều nhất | Theo dữ liệu thống kê, tối đa 90 ngày | Phụ huynh, trẻ |
| Top tên miền | Thống kê các tên miền được truy cập nhiều nhất | Theo dữ liệu thống kê, tối đa 90 ngày | Phụ huynh, trẻ |
| Số lần bị chặn | Đánh giá mức độ áp dụng chính sách | 90 ngày | Phụ huynh, trẻ |
| Policy version | Phân biệt các phiên bản chính sách | Theo vòng đời phiên bản cần thiết cho thiết bị và kiểm toán | Phụ huynh sở hữu, Agent, Server |
| Danh sách ứng dụng bị chặn | Áp dụng chính sách kiểm soát ứng dụng | Đến khi chính sách bị thay thế hoặc thiết bị bị thu hồi | Phụ huynh sở hữu, Agent |
| Danh sách tên miền bị chặn | Áp dụng chính sách lọc website | Đến khi chính sách bị thay thế hoặc thiết bị bị thu hồi | Phụ huynh sở hữu, Agent |
| Lịch sử dụng tuần | Xác định khoảng thời gian được phép hoặc bị khóa | Đến khi chính sách bị thay thế | Phụ huynh sở hữu, Agent |

Chính sách lưu trữ cần phân biệt giữa dữ liệu hoạt động lịch sử và cấu hình chính sách hiện hành. Không áp dụng thời hạn 90 ngày cho cấu hình đang có hiệu lực nếu thiết bị vẫn đang sử dụng chính sách đó.

### 2.5. Nhật ký kiểm toán và yêu cầu của trẻ

| Trường / Loại dữ liệu | Mục đích sử dụng | Thời hạn lưu | Ai xem được |
|---|---|---|---|
| `actor_id` | Xác định người thực hiện thay đổi | 90 ngày | Phụ huynh liên quan, hệ thống |
| `actor_role` | Xác định vai trò người thực hiện | 90 ngày | Phụ huynh, trẻ theo phạm vi nhật ký minh bạch |
| `action` | Ghi nhận hành động được thực hiện | 90 ngày | Phụ huynh, trẻ |
| `target_id` | Xác định đối tượng chịu tác động | 90 ngày | Phụ huynh, trẻ theo phạm vi |
| `ip_address` | Phục vụ kiểm toán và điều tra truy cập bất thường | 90 ngày | Chỉ hệ thống và người có quyền kiểm toán |
| `old_value` | Ghi nhận giá trị trước khi thay đổi | 90 ngày | Phụ huynh liên quan, trẻ xem lịch sử thay đổi phù hợp |
| `new_value` | Ghi nhận giá trị sau khi thay đổi | 90 ngày | Phụ huynh liên quan, trẻ xem lịch sử thay đổi phù hợp |
| Yêu cầu thêm giờ | Cho phép trẻ đề nghị phụ huynh điều chỉnh thời gian | 90 ngày | Trẻ và phụ huynh liên quan |
| Báo cáo chặn nhầm | Cho phép trẻ phản hồi khi website hoặc ứng dụng bị chặn không đúng | 90 ngày | Trẻ và phụ huynh liên quan |
| Trạng thái xử lý yêu cầu | Theo dõi việc phụ huynh chấp nhận hoặc từ chối yêu cầu | 90 ngày | Trẻ và phụ huynh liên quan |

Địa chỉ IP và các thông tin nhạy cảm trong audit log không được hiển thị công khai trên giao diện trẻ. Trẻ được xem nội dung minh bạch về hành động thay đổi chính sách nhưng không được phép chỉnh sửa hoặc xóa nhật ký kiểm toán.

### 2.6. Dữ liệu xác thực Agent và lưu trữ cục bộ

| Trường / Loại dữ liệu | Mục đích sử dụng | Thời hạn lưu | Ai xem được |
|---|---|---|---|
| Access token | Xác thực các request Agent gửi đến Server | Tối đa 15 phút hoặc đến khi thu hồi | Agent và Server |
| Refresh token | Xin cấp access token mới | Theo thời hạn được cấp, mặc định 30 ngày trong cấu hình hiện tại | Agent và Server |
| Token hash | Xác minh token mà không lưu token gốc ở Server | Đến khi hết hạn hoặc bị thu hồi | Chỉ hệ thống |
| Agent credentials | Lưu token để Agent có thể kết nối lại Server | Đến khi hết hạn, thu hồi hoặc gỡ thiết bị | Chỉ Agent |
| Event queue | Lưu sự kiện khi mất kết nối Server | Đến khi đồng bộ thành công hoặc bị xóa theo thời hạn lưu | Chỉ Agent |
| Policy cache | Lưu bản chính sách gần nhất để hoạt động ngoại tuyến | Đến khi được thay thế, thu hồi hoặc thiết bị bị gỡ | Chỉ Agent |

Access token và refresh token phía Server được lưu dưới dạng hash SHA-256. Token lưu cục bộ trên Agent được bảo vệ bằng AES-GCM theo cấu hình mã hóa của Agent.

Khóa mã hóa không được hardcode trong source code. Trên Windows, khóa Agent được bảo vệ bằng DPAPI; quyền truy cập thư mục dữ liệu cần được giới hạn bằng Windows ACL.

## 3. Nguyên tắc tối thiểu hóa dữ liệu và danh mục cấm

OpenGuard Kids chỉ xử lý những dữ liệu cần thiết để thực hiện chức năng quản lý việc sử dụng máy tính.

### 3.1. Dữ liệu được phép xử lý

- Tên ứng dụng đang được sử dụng.
- Tên miền website được truy cập.
- Thời lượng sử dụng.
- Dấu thời gian.
- Trạng thái chính sách.
- Sự kiện bị chặn.
- Thông tin cần thiết cho xác thực và quản lý thiết bị.

### 3.2. Dữ liệu không được thu thập

Hệ thống không được triển khai các chức năng:

1. Đọc nội dung tin nhắn, email hoặc tài liệu cá nhân.
2. Ghi lại nội dung phím gõ (keylogging).
3. Chụp ảnh màn hình để giám sát bí mật.
4. Lưu tiêu đề cửa sổ hoặc nội dung người dùng đang xem.
5. Lưu URL đầy đủ và query string nếu không cần thiết cho chức năng đã được cho phép.
6. Ẩn tiến trình hoặc dịch vụ để trẻ không biết hệ thống đang hoạt động.
7. Sử dụng rootkit hoặc kỹ thuật chống gỡ theo kiểu mã độc.
8. Gửi dữ liệu cá nhân của trẻ tới dịch vụ bên thứ ba không được phê duyệt.
9. Theo dõi trẻ em thật hoặc máy tính của người khác khi chưa có sự đồng ý hợp pháp.

### 3.3. Danh sách miễn chặn

Các tài nguyên phục vụ học tập và an toàn phải được ưu tiên bảo vệ, bao gồm:

- Cổng thông tin và dịch vụ học tập của trường.
- Tổng đài quốc gia bảo vệ trẻ em 111.
- Các dịch vụ cứu hộ và hỗ trợ khẩn cấp.
- Chức năng gọi khẩn cấp của hệ điều hành.

Việc khóa máy hoặc áp dụng chính sách không được cản trở khả năng sử dụng dịch vụ khẩn cấp của hệ điều hành.

## 4. Biện pháp bảo vệ dữ liệu

### 4.1. Bảo vệ thông tin xác thực

- Mật khẩu được băm bằng Scrypt với salt ngẫu nhiên.
- Không lưu mật khẩu dạng rõ.
- Token phía Server lưu dưới dạng SHA-256 hash.
- Session có thời hạn và có khả năng thu hồi.
- Cookie được cấu hình HttpOnly, Secure khi chạy HTTPS và SameSite=Lax.
- Các thao tác ghi dữ liệu qua cookie phải được bảo vệ bằng CSRF.

### 4.2. Mã hóa dữ liệu

- Agent sử dụng AES-GCM để bảo vệ credentials, Event Queue và Policy Cache.
- Khóa AES của Agent được bảo vệ bằng Windows DPAPI hoặc lấy từ biến môi trường trong môi trường phù hợp.
- Dữ liệu nhạy cảm phía Server phải được mã hóa AES-GCM theo các trường đã xác định trong triển khai.
- Device fingerprint và pairing code cần được bảo vệ bằng HMAC hoặc cơ chế tương đương.
- Khóa mã hóa phải được lưu tách biệt khỏi database và repository.
- Việc thay đổi khóa mã hóa phải có quy trình migration riêng; không được tự tạo khóa mới khi không giải mã được dữ liệu cũ.

### 4.3. Phân quyền truy cập

Hệ thống sử dụng ba vai trò:

| Vai trò | Quyền |
|---|---|
| `parent` | Quản lý hồ sơ trẻ, thiết bị, chính sách và xem báo cáo của gia đình mình |
| `child-view` | Xem dữ liệu minh bạch của hồ sơ trẻ được liên kết và gửi yêu cầu tới phụ huynh |
| `admin` | Quản trị các chức năng hệ thống được cấp phép, không mặc định được xem dữ liệu hoạt động của các gia đình |

Mọi API truy cập dữ liệu trẻ phải kiểm tra quyền sở hữu ở Backend. Việc ẩn nút trên Dashboard không được xem là biện pháp phân quyền đầy đủ.

## 5. Thời hạn lưu trữ và xóa dữ liệu

### 5.1. Thời hạn lưu trữ

- Dữ liệu hoạt động và thống kê: tối đa 90 ngày.
- Audit log và yêu cầu của trẻ: tối đa 90 ngày.
- Session: tối đa 12 giờ.
- Access token Agent: tối đa 15 phút.
- Refresh token Agent: theo thời hạn được cấp, mặc định 30 ngày.
- Pairing code: tối đa 10 phút.
- Hồ sơ tài khoản, trẻ và thiết bị: theo vòng đời quản lý tương ứng, trừ khi người dùng yêu cầu xóa hoặc có nghĩa vụ lưu trữ hợp pháp khác.

### 5.2. Tự động xóa dữ liệu

Server phải có tác vụ tự động dọn những bản ghi quá thời hạn lưu trữ. Việc dọn dữ liệu cần bao gồm:

- Events.
- Daily statistics.
- Audit logs.
- Yêu cầu của trẻ và các dữ liệu hoạt động liên quan.

Đối với Agent, Event Queue cần được xóa sau khi đồng bộ thành công; dữ liệu ngoại tuyến quá hạn phải được xử lý theo chính sách lưu trữ.

Thời hạn lưu trữ chỉ được xem là đã thực thi đầy đủ khi tác vụ tự động xóa đã được cấu hình và kiểm thử.

### 5.3. Xóa toàn bộ dữ liệu của trẻ

Khi phụ huynh yêu cầu xóa dữ liệu của một hồ sơ trẻ:

1. Server xác minh quyền sở hữu hồ sơ.
2. Server xóa dữ liệu hoạt động, thống kê, yêu cầu và dữ liệu liên quan theo chính sách xóa.
3. Server gửi lệnh xóa bộ đệm cục bộ tới Agent.
4. Agent xóa Event Queue và dữ liệu cục bộ thuộc hồ sơ tương ứng khi nhận được lệnh.
5. Server ghi nhận kết quả xử lý để phục vụ kiểm toán.

Nếu Agent đang ngoại tuyến, lệnh xóa phải được giữ lại và xử lý khi thiết bị kết nối lại. Trạng thái này phải được thông báo rõ ràng, không được tuyên bố đã xóa hoàn tất khi Agent chưa xác nhận.

## 6. Browser Test Mode

Browser Test Mode là chức năng thử nghiệm cho phép trẻ chủ động mở website từ giao diện thử nghiệm.

Chức năng chỉ ghi nhận:

- Tên miền do trẻ mở thông qua giao diện Browser Test Mode.
- Thời điểm bắt đầu và kết thúc lượt thử nghiệm.
- Thời lượng ước tính của lượt truy cập.

Chế độ này không theo dõi toàn bộ tab trình duyệt, lịch sử Chrome, phím gõ hoặc các ứng dụng khác trên điện thoại.

Dữ liệu Browser Test Mode được gửi về Server thông qua API và được xử lý theo cùng chính sách bảo vệ dữ liệu hoạt động.

## 7. Quyền của người sử dụng

### 7.1. Quyền của phụ huynh

- Xem dữ liệu hoạt động thuộc hồ sơ trẻ mình quản lý.
- Cấu hình chính sách sử dụng.
- Xem lịch sử thay đổi chính sách.
- Duyệt hoặc từ chối yêu cầu của trẻ.
- Yêu cầu xóa dữ liệu của trẻ.
- Thu hồi thiết bị đã ghép đôi.

### 7.2. Quyền của trẻ

- Biết hệ thống đang ghi nhận những thông tin nào.
- Xem báo cáo hoạt động của chính mình.
- Biết lý do ứng dụng hoặc website bị chặn.
- Gửi yêu cầu xin thêm giờ.
- Báo cáo website hoặc ứng dụng bị chặn nhầm.
- Xem các thay đổi chính sách có liên quan đến mình.

## 8. Phiên bản dành cho trẻ đọc

### OpenGuard Kids đang ghi nhận gì về em?

Chào em! OpenGuard Kids giúp ba mẹ và em sử dụng máy tính an toàn hơn.

Ứng dụng có thể ghi nhận:

- Tên ứng dụng em sử dụng.
- Tên website em truy cập.
- Thời gian em sử dụng máy tính.
- Những lần ứng dụng hoặc website bị chặn.
- Thời điểm ba mẹ thay đổi quy tắc sử dụng máy tính.

Ứng dụng không đọc tin nhắn, email, tài liệu, không ghi lại những gì em gõ và không chụp ảnh màn hình của em.

Khi ứng dụng đang chạy, em có thể nhìn thấy biểu tượng của OpenGuard Kids và mở màn hình để xem hoạt động của mình.

Nếu em muốn dùng máy tính thêm thời gian hoặc nghĩ rằng một website bị chặn nhầm, em có thể gửi yêu cầu để ba mẹ xem xét.

OpenGuard Kids là công cụ đồng hành cùng em, không phải công cụ theo dõi lén.

---

*OpenGuard Kids – Minh bạch, an toàn và tôn trọng quyền riêng tư của trẻ.*