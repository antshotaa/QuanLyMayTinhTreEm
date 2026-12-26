# Bản sửa lỗi tại commit 61c1da87

Bản này giữ nguyên cấu trúc dự án và sửa các luồng liên quan đến sáu lỗi đã trao đổi.

## Thay đổi

1. **KPI và biểu đồ thời lượng:** tổng thời gian trong ngày và từng ngày của biểu đồ tuần đều chỉ lấy `app_stop`. Số lượt mở ứng dụng lấy từ `app_start`, không cộng cả sự kiện mở và đóng thành hai lượt.
2. **Quota thiết bị:** trạng thái quota được lưu trong `usage_state_by_device`, khóa theo `device_id`. Bản ghi `usage_state` cũ không có mã thiết bị nên không được tự gán cho thiết bị hiện tại; việc gán mù có thể chuyển quota của trẻ/thiết bị cũ sang thiết bị mới. Vì vậy lần chạy đầu sau nâng cấp bắt đầu quota mới một lần.
3. **Không cộng trùng app và web:** thời gian dùng máy chỉ tính từ `app_stop`; thời lượng website được thống kê riêng và không cộng vào KPI thời gian dùng máy.
4. **Hai loại yêu cầu của trẻ:** `unlock_request` (xin thêm giờ) và `false_block_report` (báo chặn nhầm) được phân biệt bằng `request_type`. Duyệt báo chặn nhầm chỉ đổi trạng thái, không tạo lệnh `add_time`. Có migration cho database cũ và xử lý tương thích tiền tố `false_block:` từ Agent cũ.
5. **Chặn website:** Agent đồng bộ policy trước khi bật DNS redirect để tránh khởi động proxy với blocklist rỗng; chế độ chạy foreground của Windows Service cũng bật DNS proxy thay vì tắt cứng. Nếu không thể khởi động proxy hoặc không đủ quyền áp dụng Windows NRPT/DoH policy, ứng dụng hiển thị cảnh báo. Trên Windows, để lọc DNS toàn hệ thống, Agent/Service vẫn phải chạy bằng quyền Administrator/LocalSystem; không thể vượt qua giới hạn quyền này chỉ bằng code.
6. **Thời lượng website:** DNS không thể xác định chính xác thời gian tab được mở hoặc ở foreground. Bản sửa tạo phiên hoạt động DNS theo domain (90 giây không có truy vấn thì đóng phiên), gán tối thiểu 30 giây/phiên và lưu riêng event `domain_usage`. Dashboard ghi rõ đây là **ước tính từ hoạt động DNS**, không phải thời gian sử dụng trình duyệt chính xác. Số lượt vẫn là số truy vấn DNS, không gọi nhầm là lượt truy cập trang.

## Kiểm thử

- Chạy `PYTHONPATH=. pytest -q` trong thư mục gốc dự án.
- Trên Linux/macOS, đặt `OGK_AGENT_ENCRYPTION_KEY` thành khóa Base64 giải mã ra đúng 32 byte trước khi chạy toàn bộ test Agent có mã hóa policy. Trên Windows, Agent dùng DPAPI nếu không cấu hình khóa môi trường.
- Việc cài NRPT, vô hiệu hóa DoH theo policy và kiểm tra DNS thực tế phải được kiểm thử trên Windows với quyền Administrator/LocalSystem; môi trường kiểm thử Linux không thể xác nhận thao tác hệ điều hành này.
