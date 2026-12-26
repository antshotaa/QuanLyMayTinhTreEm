import threading
import webbrowser

try:
    import tkinter as tk
    from tkinter import messagebox, simpledialog, ttk
except ImportError:
    tk = None
    messagebox = None
    simpledialog = None
    ttk = None

try:
    import pystray  # type: ignore
    from PIL import Image, ImageDraw  # type: ignore
    HAS_PYSTRAY = True
except ImportError:
    pystray = None
    Image = None
    ImageDraw = None
    HAS_PYSTRAY = False

from agent.ipc import LocalIPCClient


TRANSPARENCY_TEXT = (
    "Chào em! OpenGuard Kids là công cụ đồng hành cùng ba mẹ giúp em dùng máy tính an toàn.\n\n"
    "Ứng dụng CHỈ ghi nhận:\n"
    "• Tên ứng dụng em mở và thời gian em sử dụng.\n"
    "• Tên trang web chính (tên miền cấp hai), không lưu đường dẫn chi tiết.\n\n"
    "Ứng dụng KHÔNG BAO GIỜ đọc tin nhắn, email, bài làm, phím em gõ hay chụp màn hình.\n"
    "Em luôn có thể xem cùng báo cáo và nhật ký thay đổi luật với ba mẹ.\n\n"
    "An toàn ưu tiên tuyệt đối (luôn mở):\n"
    "• Cổng thông tin trường học (*.edu.vn, moet.gov.vn)\n"
    "• Tổng đài quốc gia bảo vệ trẻ em 111 (111.gov.vn)\n"
    "• Dịch vụ cứu hộ & cuộc gọi khẩn cấp của hệ điều hành\n\n"
    "Mẹo nghỉ mắt 20-20-20: Mỗi 20 phút, hãy nhìn xa 6 mét trong 20 giây nhé!"
)


def format_remaining_time(seconds: int) -> str:
    mins, secs = divmod(max(0, seconds), 60)
    hours, mins = divmod(mins, 60)
    if hours > 0:
        return f"{hours} giờ {mins} phút"
    return f"{mins} phút {secs} giây"


def format_block_explanation(subject: str, reason: str, rule_owner: str = "Phụ huynh") -> str:
    """Format a transparent explanation when an app or website is blocked (NT4)."""
    return (
        f"Nội dung '{subject}' tạm thời không mở được.\n\n"
        f"• Lý do: {reason}\n"
        f"• Người đặt luật: {rule_owner}\n\n"
        "Nếu em nghĩ trang/ứng dụng này bị chặn nhầm, hãy bấm "
        "'Em nghĩ trang này bị chặn nhầm' để gửi phản hồi cho ba mẹ nhé."
    )


def _build_tray_shield_image():
    """Generate a simple visible green/blue shield icon in memory for System Tray (NT1)."""
    if not HAS_PYSTRAY:
        return None
    img = Image.new("RGB", (64, 64), color=(27, 73, 101))
    draw = ImageDraw.Draw(img)
    draw.polygon([(32, 6), (56, 16), (50, 44), (32, 58), (14, 44), (8, 16)], fill=(45, 106, 79))
    draw.ellipse((24, 22, 40, 38), fill=(255, 255, 255))
    return img


class TrayTransparencyUI:
    """Child-facing System Tray + Transparency UI (NT1, NT3, NT4, NT5, NT6, F5)."""

    def __init__(self, ipc_client: LocalIPCClient, dashboard_url: str = "http://127.0.0.1:8000/dashboard/"):
        self.ipc = ipc_client
        self.dashboard_url = dashboard_url
        self._root = None
        self._tray_icon = None
        self._time_var = None
        self._status_var = None
        self._requests_box = None

    def show_block_notice(self, subject: str, reason: str, rule_owner: str = "Phụ huynh"):
        """Show a transparent explanation whenever an app or website is blocked (NT4)."""
        msg = format_block_explanation(subject, reason, rule_owner)
        if messagebox is not None and self._root is not None:
            messagebox.showinfo("OpenGuard Kids — Lý do bị chặn", msg, parent=self._root)
        else:
            print(msg)

    def show_startup_notice(self):
        """Show mandatory startup transparency notice (NT1)."""
        msg = (
            "OpenGuard Kids đã khởi động và đang đồng hành cùng em.\n"
            "Biểu tượng luôn hiển thị ở khay hệ thống. Em có thể mở ra xem bất cứ lúc nào!"
        )
        if self._tray_icon is not None:
            try:
                self._tray_icon.notify(msg, "OpenGuard Kids")
                return
            except Exception:
                pass
        if messagebox is not None and self._root is not None:
            messagebox.showinfo("OpenGuard Kids đang chạy", msg, parent=self._root)

    def _start_system_tray(self):
        if not HAS_PYSTRAY:
            return
        image = _build_tray_shield_image()
        menu = pystray.Menu(
            pystray.MenuItem("Mở OpenGuard Kids", lambda icon, item: self._show_window()),
            pystray.MenuItem("Hôm nay em đã dùng gì (Báo cáo)", lambda icon, item: self._open_dashboard()),
            pystray.MenuItem("Xin thêm giờ", lambda icon, item: self._schedule_ui(self._handle_request_time)),
            pystray.MenuItem("Em nghĩ trang này bị chặn nhầm", lambda icon, item: self._schedule_ui(self._handle_false_block)),
            pystray.MenuItem("Thu gọn cửa sổ", lambda icon, item: self._schedule_ui(self._hide_window)),
        )
        self._tray_icon = pystray.Icon("OpenGuardKids", image, "OpenGuard Kids — Đồng hành cùng em", menu)
        threading.Thread(target=self._tray_icon.run, name="ogk-tray-icon", daemon=True).start()

    def _schedule_ui(self, func):
        if self._root is not None:
            self._root.after(0, func)

    def _show_window(self):
        if self._root is not None:
            self._root.after(0, lambda: (self._root.deiconify(), self._root.lift()))

    def _hide_window(self):
        if self._root is not None:
            self._root.withdraw()

    def _open_dashboard(self):
        webbrowser.open(self.dashboard_url)

    def _quit(self):
        if self._tray_icon is not None:
            try:
                self._tray_icon.stop()
            except Exception:
                pass
        if self._root is not None:
            self._root.destroy()

    def run(self):
        # Anti-stalkerware rule (F5): never run invisibly if UI cannot be shown
        if tk is None:
            raise RuntimeError(
                "Cannot display visible OpenGuard Kids UI (Tkinter missing); stopping per F5."
            )

        self._root = tk.Tk()
        self._root.title("OpenGuard Kids — Đồng hành cùng em")
        self._root.geometry("540x520")
        self._root.configure(bg="#f3f6f9")
        # Hide to tray instead of closing if system tray icon is active
        self._root.protocol(
            "WM_DELETE_WINDOW",
            self._root.withdraw if HAS_PYSTRAY else self._quit,
        )

        header = tk.Frame(self._root, bg="#1b4965", pady=12, padx=14)
        header.pack(fill="x")
        tk.Label(
            header,
            text="OpenGuard Kids — Công cụ đồng hành cùng em",
            font=("Segoe UI", 12, "bold"),
            fg="white",
            bg="#1b4965",
        ).pack(anchor="w")
        tk.Label(
            header,
            text="Minh bạch hai chiều • Không theo dõi lén • Tổng đài 111 luôn mở",
            font=("Segoe UI", 9),
            fg="#d8f3dc",
            bg="#1b4965",
        ).pack(anchor="w")

        self._time_var = tk.StringVar(value="Đang tải thời gian còn lại...")
        self._status_var = tk.StringVar(value="Trạng thái: Đang kết nối...")

        status_card = tk.Frame(self._root, bg="white", bd=1, relief="solid", padx=12, pady=10)
        status_card.pack(fill="x", padx=14, pady=(12, 8))
        tk.Label(
            status_card,
            textvariable=self._time_var,
            font=("Segoe UI", 13, "bold"),
            fg="#1b4965",
            bg="white",
        ).pack(anchor="w")
        tk.Label(
            status_card,
            textvariable=self._status_var,
            font=("Segoe UI", 9),
            fg="#2d6a4f",
            bg="white",
        ).pack(anchor="w", pady=(2, 0))

        btn_frame = tk.Frame(self._root, bg="#f3f6f9")
        btn_frame.pack(fill="x", padx=14, pady=4)
        tk.Button(
            btn_frame,
            text="Xin thêm giờ",
            bg="#1b4965",
            fg="white",
            font=("Segoe UI", 9, "bold"),
            padx=10,
            pady=6,
            command=self._handle_request_time,
        ).pack(side="left", padx=(0, 6))
        tk.Button(
            btn_frame,
            text="Em nghĩ trang này bị chặn nhầm",
            bg="#2d6a4f",
            fg="white",
            font=("Segoe UI", 9, "bold"),
            padx=10,
            pady=6,
            command=self._handle_false_block,
        ).pack(side="left", padx=(0, 6))
        tk.Button(
            btn_frame,
            text="Hôm nay em đã dùng gì",
            bg="#e6f0f7",
            fg="#1b4965",
            font=("Segoe UI", 9, "bold"),
            padx=10,
            pady=6,
            command=self._open_dashboard,
        ).pack(side="left")

        tk.Label(
            self._root,
            text="Ứng dụng này ghi nhận gì về em? (NT1 & NT6)",
            font=("Segoe UI", 10, "bold"),
            bg="#f3f6f9",
            fg="#1b4965",
        ).pack(anchor="w", padx=14, pady=(10, 2))
        info_box = tk.Text(self._root, height=11, width=62, wrap="word", font=("Segoe UI", 9))
        info_box.insert("1.0", TRANSPARENCY_TEXT)
        info_box.configure(state="disabled")
        info_box.pack(fill="x", padx=14)

        tk.Label(
            self._root,
            text="Yêu cầu gần nhất của em gửi tới ba mẹ (NT3)",
            font=("Segoe UI", 10, "bold"),
            bg="#f3f6f9",
            fg="#1b4965",
        ).pack(anchor="w", padx=14, pady=(10, 2))
        self._requests_box = tk.Listbox(self._root, height=5, font=("Segoe UI", 9))
        self._requests_box.pack(fill="both", expand=True, padx=14, pady=(0, 12))

        self._start_system_tray()
        self._root.after(400, self.show_startup_notice)
        self._refresh_status()
        self._poll_notifications()
        self._root.mainloop()

    def _refresh_status(self):
        if self._root is None:
            return
        try:
            data = self.ipc.get_status()
            if data.get("dashboard_url"):
                self.dashboard_url = data["dashboard_url"]
            rem = format_remaining_time(int(data.get("remaining_seconds", 0)))
            self._time_var.set(f"Thời gian còn lại hôm nay: {rem}")
            if data.get("is_locked"):
                reason = data.get("lock_reason") or "Đã hết giờ"
                self._status_var.set(f"Trạng thái: Đang tạm khóa ({reason})")
            if not data.get("dns_filter_active"):
                error = data.get("dns_filter_error") or "Kiểm tra quyền Administrator."
                self._status_var.set(f"Cảnh báo: Lọc website chưa hoạt động. {error}")
            elif data.get("is_locked"):
                reason = data.get("lock_reason") or "Đã hết giờ"
                self._status_var.set(f"Trạng thái: Đang tạm khóa ({reason})")
            else:
                self._status_var.set("Trạng thái: Đang cho phép sử dụng • Lọc website đang bật")

            if self._requests_box is not None:
                self._requests_box.delete(0, "end")
                reqs = data.get("recent_requests") or []
                if not reqs:
                    self._requests_box.insert("end", "Chưa có yêu cầu nào trong phiên này.")
                else:
                    for req in reqs:
                        self._requests_box.insert(
                            "end", f"[{req.get('status', 'Đã gửi')}] {req.get('subject', '')}"
                        )
        except Exception:
            self._status_var.set("Trạng thái: Đang kết nối tới dịch vụ OpenGuard Kids...")
        self._root.after(4000, self._refresh_status)

    def _poll_notifications(self):
        if self._root is None:
            return
        try:
            notices = self.ipc.pop_notifications()
            for item in notices:
                kind = item.get("kind", "")
                if kind in ("blocked_app", "blocked_domain"):
                    self.show_block_notice(
                        subject=item.get("subject", ""),
                        reason=item.get("reason", ""),
                        rule_owner=item.get("rule_owner", "Phụ huynh"),
                    )
                elif messagebox is not None:
                    messagebox.showinfo(
                        item.get("title", "OpenGuard Kids"),
                        item.get("reason", ""),
                        parent=self._root,
                    )
                    if kind == "override_granted":
                        self._refresh_status()
        except Exception:
            pass
        self._root.after(2000, self._poll_notifications)

    def _handle_request_time(self):
        reason = simpledialog.askstring(
            "Xin thêm giờ",
            "Em muốn xin thêm giờ để làm gì? (ví dụ: làm xong bài tập Toán)",
            parent=self._root,
        )
        if reason:
            try:
                self.ipc.request_extra_time(reason)
                messagebox.showinfo(
                    "Đã gửi yêu cầu",
                    "Yêu cầu xin thêm giờ đã được gửi tới ba mẹ!",
                    parent=self._root,
                )
                self._refresh_status()
            except Exception as exc:
                messagebox.showerror("Lỗi", f"Không gửi được yêu cầu: {exc}", parent=self._root)

    def _handle_false_block(self):
        subject = simpledialog.askstring(
            "Em nghĩ trang này bị chặn nhầm",
            "Nhập tên trang web hoặc ứng dụng em nghĩ bị chặn nhầm:",
            parent=self._root,
        )
        if subject:
            try:
                self.ipc.report_false_block(subject)
                messagebox.showinfo(
                    "Đã gửi phản hồi",
                    "Phản hồi của em đã được ghi nhận và gửi tới ba mẹ!",
                    parent=self._root,
                )
                self._refresh_status()
            except Exception as exc:
                messagebox.showerror("Lỗi", f"Không gửi được phản hồi: {exc}", parent=self._root)
