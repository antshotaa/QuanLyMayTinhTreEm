try:
    import tkinter as tk
    from tkinter import messagebox, simpledialog
except ImportError:
    tk = None
    messagebox = None
    simpledialog = None

from agent.ipc import LocalIPCClient


TRANSPARENCY_TEXT = (
    "Chào em! OpenGuard Kids là công cụ đồng hành cùng ba mẹ giúp em dùng máy tính an toàn.\n\n"
    "Ứng dụng CHỈ ghi nhận:\n"
    "• Tên ứng dụng em mở và thời gian em sử dụng.\n"
    "• Tên trang web (tên miền chính), không lưu đường dẫn chi tiết.\n\n"
    "Ứng dụng KHÔNG BAO GIỜ đọc tin nhắn, email, bài làm, phím em gõ hay chụp màn hình.\n"
    "Các trang của trường học và Tổng đài bảo vệ trẻ em 111 luôn được mở."
)


def format_remaining_time(seconds: int) -> str:
    mins, secs = divmod(max(0, seconds), 60)
    hours, mins = divmod(mins, 60)
    if hours > 0:
        return f"{hours} giờ {mins} phút"
    return f"{mins} phút {secs} giây"


class TrayTransparencyUI:
    """Child-facing transparency window and request buttons (NT1, NT3, NT4, NT5)."""

    def __init__(self, ipc_client: LocalIPCClient):
        self.ipc = ipc_client
        self._root = None
        self._time_var = None
        self._status_var = None

    def show_block_notice(self, subject: str, reason: str, rule_owner: str = "Phụ huynh"):
        """Show a transparent explanation whenever an app or website is blocked (NT4)."""
        msg = (
            f"Nội dung '{subject}' tạm thời không mở được.\n"
            f"Lý do: {reason}\n"
            f"Người đặt luật: {rule_owner}\n\n"
            "Nếu em nghĩ trang/ứng dụng này bị chặn nhầm, hãy bấm 'Em nghĩ trang này bị chặn nhầm'."
        )
        if messagebox is not None:
            messagebox.showinfo("OpenGuard Kids — Thông báo", msg)
        else:
            print(msg)

    def run(self):
        if tk is None:
            raise RuntimeError("Tkinter is not available in this Python environment")

        self._root = tk.Tk()
        self._root.title("OpenGuard Kids — Đồng hành cùng em")
        self._root.geometry("460x380")
        self._root.resizable(False, False)

        self._time_var = tk.StringVar(value="Đang tải thời gian còn lại...")
        self._status_var = tk.StringVar(value="Trạng thái: Đang hoạt động minh bạch")

        tk.Label(
            self._root,
            text="OpenGuard Kids đang đồng hành cùng em",
            font=("Segoe UI", 12, "bold"),
        ).pack(pady=(12, 4))

        tk.Label(self._root, textvariable=self._time_var, font=("Segoe UI", 11)).pack(pady=4)
        tk.Label(self._root, textvariable=self._status_var, fg="#2d6a4f").pack(pady=2)

        info_box = tk.Text(self._root, height=8, width=54, wrap="word")
        info_box.insert("1.0", TRANSPARENCY_TEXT)
        info_box.configure(state="disabled")
        info_box.pack(padx=12, pady=10)

        btn_frame = tk.Frame(self._root)
        btn_frame.pack(pady=8)

        tk.Button(
            btn_frame,
            text="Xin thêm giờ",
            width=18,
            command=self._handle_request_time,
        ).grid(row=0, column=0, padx=6)

        tk.Button(
            btn_frame,
            text="Em nghĩ trang này bị chặn nhầm",
            width=26,
            command=self._handle_false_block,
        ).grid(row=0, column=1, padx=6)

        self._refresh_status()
        self._root.mainloop()

    def _refresh_status(self):
        if self._root is None:
            return
        try:
            data = self.ipc.get_status()
            rem = format_remaining_time(int(data.get("remaining_seconds", 0)))
            self._time_var.set(f"Thời gian còn lại hôm nay: {rem}")
            state = "Đang tạm khóa" if data.get("is_locked") else "Đang cho phép sử dụng"
            self._status_var.set(f"Trạng thái: {state}")
        except Exception:
            self._status_var.set("Trạng thái: Đang kết nối tới dịch vụ...")
        self._root.after(5000, self._refresh_status)

    def _handle_request_time(self):
        reason = simpledialog.askstring(
            "Xin thêm giờ",
            "Em muốn xin thêm giờ để làm gì? (ví dụ: làm bài tập)",
            parent=self._root,
        )
        if reason:
            try:
                self.ipc.request_extra_time(reason)
                messagebox.showinfo("Đã gửi", "Yêu cầu xin thêm giờ đã được gửi tới ba mẹ.")
            except Exception as exc:
                messagebox.showerror("Lỗi", f"Không gửi được yêu cầu: {exc}")

    def _handle_false_block(self):
        subject = simpledialog.askstring(
            "Báo chặn nhầm",
            "Nhập tên trang web hoặc ứng dụng em nghĩ bị chặn nhầm:",
            parent=self._root,
        )
        if subject:
            try:
                self.ipc.report_false_block(subject)
                messagebox.showinfo("Đã gửi", "Phản hồi của em đã được gửi tới ba mẹ.")
            except Exception as exc:
                messagebox.showerror("Lỗi", f"Không gửi được phản hồi: {exc}")
