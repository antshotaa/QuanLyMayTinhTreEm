import base64
import os
import secrets

from functools import lru_cache
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from agent.config import settings


MAGIC = b"OGK1"
NONCE_SIZE = 12
KEY_SIZE = 32

# Phân biệt mục đích sử dụng của từng khóa dữ liệu.
def _build_aad(purpose: str) -> bytes:
    return f"OpenGuardKids:Agent:v1:{purpose}".encode("utf-8")


class CryptoError(Exception):
    """Lỗi khi mã hóa hoặc giải mã dữ liệu."""


@lru_cache(maxsize=1)
def get_master_key() -> bytes:
    """
    Lấy khóa AES-256.

    Ưu tiên:
    1. Biến môi trường OGK_AGENT_ENCRYPTION_KEY.
    2. DPAPI trên Windows.
    """

    env_key = os.getenv("OGK_AGENT_ENCRYPTION_KEY")

    if env_key:
        try:
            encoded = env_key.strip()
            encoded += "=" * (-len(encoded) % 4)

            key = base64.b64decode(
                encoded,
                altchars=b"-_",
                validate=True,
            )

        except Exception as exc:
            raise CryptoError(
                "OGK_AGENT_ENCRYPTION_KEY không hợp lệ"
            ) from exc

        if len(key) != KEY_SIZE:
            raise CryptoError(
                "Khóa AES phải có độ dài đúng 32 bytes"
            )

        return key

    # Không dùng DPAPI trên Linux.
    if os.name != "nt":
        raise CryptoError(
            "Cần cấu hình OGK_AGENT_ENCRYPTION_KEY "
            "trên hệ điều hành không phải Windows"
        )

    try:
        import win32crypt
    except ImportError as exc:
        raise CryptoError(
            "Thiếu pywin32 để sử dụng Windows DPAPI"
        ) from exc
    
    settings.data_dir.mkdir(
        parents=True,
        exist_ok=True,
    )

    key_path = settings.data_dir / "agent_master_key.dpapi"

    # Nếu khóa đã tồn tại thì giải mã bằng DPAPI.
    if key_path.exists():
        try:
            _, key = win32crypt.CryptUnprotectData(
                key_path.read_bytes(),
                None,
                None,
                None,
                0x4,  # CRYPTPROTECT_LOCAL_MACHINE
            )
        except Exception as exc:
            raise CryptoError(
                "Không thể giải mã khóa AES bằng DPAPI. "
                "Không được tự tạo khóa mới."
            ) from exc

        if len(key) != KEY_SIZE:
            raise CryptoError("Khóa AES trong DPAPI không hợp lệ")

        return key

    # Chỉ tạo khóa khi chưa tồn tại.
    key = secrets.token_bytes(KEY_SIZE)

    protected_key = win32crypt.CryptProtectData(
        key,
        "OpenGuard Kids Agent AES Key",
        None,
        None,
        None,
        0x4,  # CRYPTPROTECT_LOCAL_MACHINE
    )

    # Ghi file tạm rồi thay thế để tránh file khóa ghi dở.
    temp_path = key_path.with_suffix(".tmp")
    temp_path.write_bytes(protected_key)
    os.replace(temp_path, key_path)

    return key


def clear_master_key_cache():
    """Xóa khóa khỏi cache trong các trường hợp cần kiểm thử."""
    get_master_key.cache_clear()


def is_encrypted(value) -> bool:
    """Kiểm tra dữ liệu có sử dụng định dạng mã hóa OGK1 hay không."""
    if value is None:
        return False

    if isinstance(value, str):
        value = value.encode("utf-8")

    return bytes(value).startswith(MAGIC)


def encrypt_text(value: str, purpose: str) -> bytes:
    """Mã hóa chuỗi bằng AES-256-GCM."""

    if not isinstance(value, str):
        raise TypeError("Dữ liệu cần mã hóa phải là string")

    key = get_master_key()
    nonce = secrets.token_bytes(NONCE_SIZE)

    aes = AESGCM(key)

    ciphertext = aes.encrypt(
        nonce,
        value.encode("utf-8"),
        _build_aad(purpose),
    )

    return MAGIC + nonce + ciphertext


def decrypt_text(value, purpose: str) -> str | None:
    """Giải mã dữ liệu AES-GCM hoặc đọc dữ liệu plaintext cũ."""

    if value is None:
        return None

    raw = value.encode("utf-8") if isinstance(value, str) else bytes(value)

    # Hỗ trợ đọc dữ liệu cũ trước khi mã hóa.
    if not raw.startswith(MAGIC):
        return raw.decode("utf-8")

    if len(raw) < len(MAGIC) + NONCE_SIZE + 16:
        raise CryptoError("Dữ liệu mã hóa không hợp lệ")

    nonce_start = len(MAGIC)
    nonce_end = nonce_start + NONCE_SIZE

    nonce = raw[nonce_start:nonce_end]
    ciphertext = raw[nonce_end:]

    try:
        plaintext = AESGCM(get_master_key()).decrypt(
            nonce,
            ciphertext,
            _build_aad(purpose),
        )

        return plaintext.decode("utf-8")

    except (InvalidTag, UnicodeDecodeError) as exc:
        raise CryptoError(
            "Giải mã thất bại: dữ liệu bị thay đổi "
            "hoặc khóa không khớp"
        ) from exc