import argparse
import hashlib
import os
import platform
import sys
import threading
import uuid


def build_device_fingerprint() -> str:
    """Build a stable identifier for this device."""
    identity = "|".join(
        (
            platform.system(),
            platform.machine(),
            platform.node(),
            f"{uuid.getnode():012x}",
        )
    )
    return hashlib.sha256(identity.encode("utf-8")).hexdigest()


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Khởi chạy OpenGuard Kids Agent và giao diện minh bạch."
    )
    parser.add_argument(
        "--pairing-code",
        help="Mã ghép đôi 8 ký tự do phụ huynh tạo trên Dashboard.",
    )
    parser.add_argument(
        "--disable-dns-proxy",
        action="store_true",
        help="Không khởi chạy DNS Proxy.",
    )
    parser.add_argument(
        "--dry-run-lock",
        action="store_true",
        help="Không khóa phiên Windows thật; chỉ dùng để kiểm thử.",
    )
    return parser.parse_args(argv)


def ensure_enrolled(api, pairing_code: str | None) -> str:
    """Enroll this device if credentials do not exist."""
    credentials = api.get_credentials()

    if credentials:
        print(f"Thiết bị đã ghép đôi: {credentials['device_id']}")
        return ""

    code = (
        pairing_code or os.getenv("OGK_PAIRING_CODE", "")
    ).strip().upper()

    if not code:
        try:
            code = input(
                "Nhập mã ghép đôi 8 ký tự từ Dashboard: "
            ).strip().upper()
        except EOFError as exc:
            raise RuntimeError(
                "Chưa có thông tin ghép đôi. "
                "Hãy chạy trong terminal hoặc truyền --pairing-code."
            ) from exc

    if len(code) != 8:
        raise ValueError("Mã ghép đôi phải gồm đúng 8 ký tự.")

    print("Đang ghép đôi thiết bị với OpenGuard Kids Server...")

    result = api.enroll(
        code,
        build_device_fingerprint()
    )

    print(f"Ghép đôi thành công. Device ID: {result['device_id']}")

    return result.get("child_id", "")


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)

    from agent.config import settings
    from agent.api.client import AgentAPIClient, APIClientError
    from agent.core.agent import OpenGuardAgent
    from agent.ipc import LocalIPCClient, LocalIPCServer
    from agent.storage.local_store import init_db
    from agent.ui.tray_app import TrayTransparencyUI

    print("=" * 52)
    print("OpenGuard Kids — Agent")
    print("=" * 52)
    print(f"Server: {settings.server_url}")
    print(f"Local database: {settings.database_path}")

    try:
        init_db()

        api = AgentAPIClient()
        child_id = ensure_enrolled(api, args.pairing_code)

    except (APIClientError, OSError, ValueError, RuntimeError) as exc:
        print(
            f"Không thể khởi động OpenGuard Kids: {exc}",
            file=sys.stderr
        )
        return 1

    agent = OpenGuardAgent(
        child_id=child_id,
        enforce_os_lock=not args.dry_run_lock,
    )

    ipc = LocalIPCServer(
        get_status=agent.get_status,
        on_child_request=agent.submit_child_request,
        pop_notifications=agent.pop_notifications,
    )

    try:
        ipc.start()
    except OSError as exc:
        print(
            f"Không thể mở cổng giao tiếp nội bộ: {exc}",
            file=sys.stderr
        )
        agent.stop()
        return 1

    def run_agent() -> None:
        try:
            agent.start(
                enable_dns_proxy=not args.disable_dns_proxy
            )

        except OSError as exc:
            if args.disable_dns_proxy:
                print(
                    f"Agent không thể khởi động: {exc}",
                    file=sys.stderr
                )
                agent.stop()
                return

            warning = (
                f"DNS Proxy không khởi động được ({exc}). "
                "Lọc website qua DNS hiện không hoạt động; chỉ còn chặn ứng dụng và giới hạn thời gian."
            )
            print(f"CẢNH BÁO: {warning}")
            agent._push_notification(
                kind="dns_filter_warning",
                title="Lọc website chưa hoạt động",
                subject="Windows DNS",
                reason=warning,
                rule_owner="OpenGuard Kids",
            )

            agent.dns_proxy.stop()

            try:
                agent.start(enable_dns_proxy=False)
            except Exception as fallback_exc:
                print(
                    f"Agent gặp lỗi và đã dừng: {fallback_exc}",
                    file=sys.stderr
                )
                agent.stop()

        except Exception as exc:
            print(
                f"Agent gặp lỗi và đã dừng: {exc}",
                file=sys.stderr
            )
            agent.stop()

    worker = threading.Thread(
        target=run_agent,
        name="ogk-agent-main",
        daemon=True,
    )
    worker.start()

    ipc_client = LocalIPCClient(
        token=ipc.token,
        host=ipc.host,
        port=ipc.port,
    )

    tray_ui = TrayTransparencyUI(
        ipc_client=ipc_client,
        dashboard_url=f"{settings.server_url}/dashboard/",
    )

    print("Agent đã khởi chạy.")
    print("Cửa sổ minh bạch sẽ hiển thị trên màn hình.")
    print("Nhấn Ctrl+C hoặc chọn 'Đóng giao diện' để dừng Agent.")

    # 6. Run visible UI on the main thread
    try:
        tray_ui.run()

    except KeyboardInterrupt:
        print("Đang dừng OpenGuard Kids...")

    except Exception as exc:
        print(
            f"Không thể hiển thị giao diện minh bạch: {exc}",
            file=sys.stderr
        )
        return 1

    finally:
        # 7. Báo dừng trước, đợi worker kết thúc rồi mới khôi phục DNS.
        agent._stop_event.set()
        worker.join(timeout=10)

        # Nếu worker vẫn chưa dừng, cảnh báo thay vì giả định đã dừng an toàn.
        if worker.is_alive():
            print(
                "CẢNH BÁO: Agent worker chưa dừng hoàn toàn. "
                "Cần kiểm tra trạng thái DNS Windows.",
                file=sys.stderr,
            )

        agent.stop()
        ipc.stop()

        print("OpenGuard Kids Agent đã dừng.")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())