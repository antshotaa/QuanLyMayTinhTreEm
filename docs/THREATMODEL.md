# Mô hình mối đe dọa (STRIDE) và Checklist ASVS — OGK

Tài liệu phân tích rủi ro bảo mật và quyền riêng tư cho hệ thống quản lý việc sử dụng máy tính của trẻ em trên Windows (OGK-Agent, OGK-Server, Dashboard), đảm bảo đúng tính chất công cụ đồng hành minh bạch, không phải phần mềm theo dõi lén.

## 1. Bảng mối đe dọa theo mô hình STRIDE

| # | Mối đe dọa | Loại STRIDE | Kịch bản tấn công / lạm dụng | Tác động | Biện pháp giảm thiểu / giới hạn |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | Chính trẻ chỉnh đồng hồ hoặc can thiệp bộ đếm giờ | Tampering (Làm giả/chỉnh sửa dữ liệu) | Trẻ lùi hoặc tăng giờ hệ thống Windows để kéo dài thời gian sử dụng hoặc né hạn mức | Vượt hạn mức thời gian học/chơi cho phép | Dùng đồng hồ đơn điệu (`monotonic clock`) kết hợp đối chiếu thời gian máy chủ qua nhịp tim; ghi nhận sự kiện bất thường khi phát hiện lệch giờ |
| 2 | Chính trẻ tìm đường vòng chặn web/ứng dụng | Bypass / Tampering | Trẻ đổi tên file `.exe`, đổi DNS sang `8.8.8.8`, bật DoH/DoT hoặc dùng IP/VPN | Vào được ứng dụng hoặc trang web bị hạn chế | Đối chiếu cả tên tiến trình và mã băm SHA-256 của tệp thực thi; chạy DNS proxy cục bộ `127.0.0.1:53`, chặn DoH/canary và phân tích rõ từng đường vòng trong phụ lục kỹ thuật |
| 3 | Chính trẻ cố tắt agent hoặc sửa file cấu hình cục bộ | Elevation of Privilege / Tampering | Tài khoản trẻ cố dừng dịch vụ/tiến trình agent hoặc sửa file cấu hình/bộ đệm SQLite trên máy | Tắt kiểm soát hoặc làm sai lệch dữ liệu cục bộ | Tài khoản trẻ không thuộc nhóm Administrators; dịch vụ chạy dưới `LocalSystem`, thư mục cấu hình đặt ACL chỉ `SYSTEM` và `Administrators` được ghi; agent không ẩn mình và tự dừng nếu không hiển thị được biểu tượng minh bạch |
| 4 | Sản phẩm bị lạm dụng làm phần mềm theo dõi người lớn (stalkerware) | Information Disclosure / Spoofing | Kẻ xấu cài đặt hoặc dùng hệ thống để theo dõi bí mật người khác mà không có sự đồng ý hợp pháp | Xâm phạm quyền riêng tư và trái mục đích thiết kế | Cấm tuyệt đối chế độ ẩn tiến trình/dịch vụ, thu thập keystroke/ảnh chụp màn hình/nội dung tin nhắn; luôn hiển thị biểu tượng khay, màn hình minh bạch và ghi nhận sự đồng ý của phụ huynh khi ghép đôi |
| 5 | Giả mạo yêu cầu hoặc chính sách giữa Agent và Server | Spoofing / Tampering | Thiết bị giả mạo gửi sự kiện hoặc chính sách bị sửa đổi trên đường truyền/bộ nhớ | Nhận sai lệnh khóa/mở khóa hoặc áp sai luật | Dùng HTTPS TLS 1.2+ kèm ghim chứng chỉ (certificate pinning); cấp token ngắn hạn + refresh token gắn `device_id` và kiểm tra tính toàn vẹn/phiên bản chính sách |
| 6 | Đánh cắp hoặc đoán mật khẩu / phiên đăng nhập phụ huynh | Spoofing / Elevation of Privilege | Tấn công dò mật khẩu nhiều lần, chiếm phiên đăng nhập hoặc gọi API của người dùng khác | Truy cập trái phép tài khoản và thiết bị của gia đình | Băm mật khẩu mạnh (tối thiểu 10 ký tự), khóa tạm sau số lần sai quy định và giới hạn tần suất theo IP; dùng cookie/token an toàn, hủy phiên khi đăng xuất và kiểm tra quyền sở hữu ở tầng truy vấn (chống IDOR) |
| 7 | Gửi lặp sự kiện hoặc gián đoạn mạng/máy chủ | Repudiation / Denial of Service | Mất mạng hoặc server ngừng hoạt động làm gửi trùng lô sự kiện hoặc mất đồng bộ | Đếm trùng thời gian/sự kiện hoặc treo/lỗi khi mất kết nối | Đệm sự kiện ngoại tuyến kèm khóa chống trùng (`idempotency key`) khi đồng bộ lại; giữ chính sách cục bộ và xác định rõ hành vi fail-open/fail-closed khi mất kết nối dài ngày |
| 8 | Rò rỉ hoặc lưu dữ liệu nhạy cảm của trẻ quá lâu | Information Disclosure | Lưu URL đầy đủ, tiêu đề cửa sổ, dữ liệu bên thứ ba hoặc giữ log quá hạn quy định | Lộ thông tin cá nhân của trẻ | Áp dụng tối thiểu dữ liệu (chỉ tên app, tên miền cấp 2, thời lượng, dấu thời gian); tự động xóa dữ liệu sau 90 ngày và hỗ trợ xóa toàn bộ dữ liệu theo yêu cầu |

## 2. Checklist đối chiếu OWASP ASVS (mức áp dụng cho đồ án)

* **V2 — Xác thực:** mật khẩu tối thiểu 10 ký tự, băm an toàn (Argon2id/scrypt), có giới hạn tần suất và khóa tạm sau khi đăng nhập sai liên tiếp.
* **V3 — Quản lý phiên & token:** phiên/token có thời hạn rõ ràng, hỗ trợ thu hồi/đăng xuất phía máy chủ, thiết lập cờ bảo mật phù hợp.
* **V4 — Kiểm soát truy cập:** phân biệt vai trò (`parent`, `child-view`, `admin`) và kiểm tra quyền sở hữu tài nguyên ở tầng truy vấn (chống IDOR).
* **V7 — Ghi nhận sự kiện & kiểm toán:** ghi nhật ký các thao tác quan trọng (ai, lúc nào, IP, giá trị cũ/mới) và không ghi dữ liệu nhạy cảm dư thừa.
* **V9 — Truyền thông an toàn:** sử dụng TLS 1.2+ cho kênh giao tiếp và kiểm tra chứng chỉ phía agent.
* **V10 — Mã nguồn & cấu hình:** không hardcode khóa bí mật, tách cấu hình môi trường và tuân thủ danh sách cấm của đề bài.
