# Quyền riêng tư và minh bạch dữ liệu — OGK

Hệ thống được thiết kế làm công cụ đồng hành hỗ trợ cha mẹ cùng trẻ sử dụng máy tính an toàn, không phải phần mềm theo dõi lén hay phần mềm gián điệp.

## 1. Bảng dữ liệu — Mục đích — Thời hạn — Ai xem được

| Trường / Loại dữ liệu | Mục đích sử dụng | Thời hạn lưu | Ai xem được |
| :--- | :--- | :--- | :--- |
| `ts` | Ghi nhận thời điểm phát sinh sự kiện để tính thời lượng, cảnh báo hạn mức và lập báo cáo | 90 ngày (tự động xóa sau khi hết hạn) | Phụ huynh, Trẻ (xem minh bạch) |
| `device_id`, `child_id` | Gắn sự kiện đúng thiết bị và đúng hồ sơ trẻ, kiểm tra quyền sở hữu thiết bị | Tối đa 90 ngày với dữ liệu sự kiện; theo vòng đời ghép đôi với thiết bị | Phụ huynh, Hệ thống (kiểm tra phân quyền) |
| `type` | Xác định loại sự kiện (`app_start`, `app_stop`, `domain_query`, `blocked_app`, `blocked_domain`, `quota_warning`, `locked`, `unlock_request`, `override_granted`) | 90 ngày | Phụ huynh, Trẻ (xem minh bạch) |
| `subject` | Tên ứng dụng hoặc tên miền cấp hai liên quan đến sự kiện; không lưu URL đầy đủ hay tiêu đề cửa sổ | 90 ngày | Phụ huynh, Trẻ (xem minh bạch) |
| `duration_sec` | Tính thời gian sử dụng thực tế, kiểm tra hạn mức và lập báo cáo ngày/tuần | 90 ngày | Phụ huynh, Trẻ (xem minh bạch) |
| `policy_id` | Đối chiếu phiên bản chính sách đang có hiệu lực tại thời điểm xảy ra sự kiện | 90 ngày | Phụ huynh, Trẻ (xem nhật ký luật) |
| Nhật ký thay đổi luật & yêu cầu của trẻ | Đảm bảo minh bạch hai chiều và xử lý nút xin thêm giờ / báo chặn nhầm | 90 ngày | Phụ huynh, Trẻ |

## 2. Nguyên tắc tối thiểu dữ liệu và danh mục cấm
* Chỉ thu thập siêu dữ liệu cần thiết: tên ứng dụng, tên miền cấp hai, thời lượng, dấu thời gian.
* Không lưu URL đầy đủ, tiêu đề cửa sổ, nội dung gõ phím, ảnh chụp màn hình.
* Không đọc nội dung tin nhắn, email, tài liệu; không ẩn tiến trình/dịch vụ hay dùng kỹ thuật rootkit/chống gỡ kiểu mã độc; không gửi dữ liệu cho dịch vụ bên thứ ba; không thử nghiệm trên trẻ em thật hoặc máy người khác khi chưa có sự đồng ý.
* Luôn giữ danh sách miễn chặn vĩnh viễn: cổng thông tin trường học, Tổng đài quốc gia bảo vệ trẻ em 111, dịch vụ cứu hộ khẩn cấp (và không chặn cuộc gọi khẩn cấp của hệ điều hành).

## 3. Tự động xóa và xóa toàn bộ dữ liệu
* Dữ liệu vượt quá thời hạn lưu trữ 90 ngày được tự động xóa.
* Khi phụ huynh chọn xóa toàn bộ dữ liệu của trẻ, dữ liệu được xóa đồng thời trên máy chủ và trong bộ đệm cục bộ của agent.

## 4. Phiên bản dành cho trẻ đọc (Học sinh tiểu học)
* Ứng dụng giúp ba mẹ đồng hành cùng em, không giấu em và không lén nhìn màn hình hay tin nhắn của em.
* Khi chạy, ứng dụng luôn có biểu tượng dưới khay, có thông báo khi mở máy và có trang cho em xem mình đang dùng gì, còn bao nhiêu thời gian.
* Em chỉ thấy các thông tin đơn giản như tên ứng dụng, tên trang web, thời gian đã dùng và lý do khi bị chặn.
* Em có thể bấm **Xin thêm giờ** hoặc **Em nghĩ trang này bị chặn nhầm** để gửi cho ba mẹ, và luôn vào được trang của trường, **Tổng đài 111** cùng **cuộc gọi khẩn cấp**.
