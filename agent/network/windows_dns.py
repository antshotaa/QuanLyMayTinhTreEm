"""Windows DNS integration for OpenGuard Kids.

Installs an NRPT rule that sends Windows DNS lookups to the local Agent DNS
proxy. It also disables DNS-over-HTTPS in Chrome, Edge and Firefox while the
Agent is active, then restores the previous registry policy values on a clean
shutdown.

The Agent/Windows Service must run elevated (Administrator/LocalSystem).
"""

from __future__ import annotations
import ipaddress
import base64
import json
import os
from pathlib import Path
import subprocess
import sys
from typing import Any

NRPT_DISPLAY_NAME = "OpenGuard Kids DNS Filter"
NRPT_COMMENT = "OpenGuardKids-managed-v1"

# (registry subkey, value name, registry type, enforced value)
# Chrome and Edge use a string policy; Firefox uses its enterprise policy keys.
DOH_POLICY_SETTINGS = (
    (r"SOFTWARE\Policies\Google\Chrome", "DnsOverHttpsMode", "REG_SZ", "off"),
    (r"SOFTWARE\Policies\Microsoft\Edge", "DnsOverHttpsMode", "REG_SZ", "off"),
    (r"SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS", "Enabled", "REG_DWORD", 0),
    (r"SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS", "Locked", "REG_DWORD", 1),
)


class WindowsDNSConfigurationError(RuntimeError):
    """Raised when Windows DNS settings cannot be configured safely."""


class WindowsDNSManager:
    """Manage only the DNS rule and browser policy values created by OpenGuard Kids."""

    def __init__(self, state_path: Path):
        self.state_path = Path(state_path)

    @staticmethod
    def _is_admin() -> bool:
        if os.name != "nt":
            return False
        try:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False

    @staticmethod
    def _run_powershell(script: str) -> str:
        encoded = base64.b64encode(script.encode("utf-16le")).decode("ascii")
        try:
            result = subprocess.run(
                [
                    "powershell.exe", "-NoProfile", "-NonInteractive",
                    "-ExecutionPolicy", "Bypass", "-EncodedCommand", encoded,
                ],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=25,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise WindowsDNSConfigurationError(
                f"Không chạy được PowerShell để cấu hình DNS: {exc}"
            ) from exc

        if result.returncode != 0:
            detail = (result.stderr or result.stdout or "PowerShell failed").strip()
            raise WindowsDNSConfigurationError(detail[-1500:])
        return result.stdout.strip()

    def _read_state(self) -> dict[str, Any]:
        if not self.state_path.exists():
            return {"registry": [], "nrpt_managed": False}
        try:
            state = json.loads(self.state_path.read_text(encoding="utf-8"))
            if not isinstance(state, dict):
                raise ValueError("state must be an object")
            if not isinstance(state.get("registry", []), list):
                raise ValueError("registry backup must be a list")
            return state
        except (OSError, json.JSONDecodeError, ValueError) as exc:
            raise WindowsDNSConfigurationError(
                f"File backup DNS bị lỗi: {self.state_path}"
            ) from exc

    def _write_state(self, state: dict[str, Any]):
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.state_path.with_suffix(self.state_path.suffix + ".tmp")
        temporary.write_text(
            json.dumps(state, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        temporary.replace(self.state_path)

    @staticmethod
    def _registry_type(winreg, type_name: str) -> int:
        if type_name == "REG_DWORD":
            return winreg.REG_DWORD
        return winreg.REG_SZ

    @classmethod
    def _capture_browser_doh_values(cls) -> list[dict[str, Any]]:
        if os.name != "nt":
            return []
        import winreg

        backups: list[dict[str, Any]] = []
        for key_path, value_name, _type_name, _enforced_value in DOH_POLICY_SETTINGS:
            item: dict[str, Any] = {
                "key": key_path,
                "name": value_name,
                "value_existed": False,
                "value": None,
                "type": None,
            }
            try:
                with winreg.OpenKey(
                    winreg.HKEY_LOCAL_MACHINE, key_path, 0, winreg.KEY_READ
                ) as key:
                    try:
                        value, value_type = winreg.QueryValueEx(key, value_name)
                        item.update(
                            value_existed=True,
                            value=value,
                            type=value_type,
                        )
                    except FileNotFoundError:
                        pass
            except FileNotFoundError:
                pass
            backups.append(item)
        return backups

    @classmethod
    def _set_browser_doh_off(cls):
        if os.name != "nt":
            return
        import winreg

        for key_path, value_name, type_name, value in DOH_POLICY_SETTINGS:
            with winreg.CreateKeyEx(
                winreg.HKEY_LOCAL_MACHINE,
                key_path,
                0,
                winreg.KEY_SET_VALUE,
            ) as key:
                winreg.SetValueEx(
                    key,
                    value_name,
                    0,
                    cls._registry_type(winreg, type_name),
                    value,
                )

    @staticmethod
    def _restore_browser_doh(state: dict[str, Any]):
        if os.name != "nt":
            return
        import winreg

        for item in state.get("registry", []):
            key_path = item.get("key")
            # Backward compatibility with state files created by the earlier version.
            value_name = item.get("name") or "DnsOverHttpsMode"
            if not key_path:
                continue
            try:
                with winreg.CreateKeyEx(
                    winreg.HKEY_LOCAL_MACHINE,
                    key_path,
                    0,
                    winreg.KEY_SET_VALUE,
                ) as key:
                    if item.get("value_existed"):
                        winreg.SetValueEx(
                            key,
                            value_name,
                            0,
                            int(item.get("type", winreg.REG_SZ)),
                            item.get("value", ""),
                        )
                    else:
                        try:
                            winreg.DeleteValue(key, value_name)
                        except FileNotFoundError:
                            pass
            except OSError:
                # Continue restoring the remaining browser policy entries.
                pass

    @staticmethod
    def _nrpt_script(remove: bool = False) -> str:
        if remove:
            return rf"""
$ErrorActionPreference = 'Stop'
$marker = '{NRPT_COMMENT}'
$display = '{NRPT_DISPLAY_NAME}'
$rules = @(Get-DnsClientNrptRule | Where-Object {{ $_.Comment -eq $marker -and $_.DisplayName -eq $display }})
foreach ($rule in $rules) {{
    Remove-DnsClientNrptRule -Name $rule.Name -Force
}}
Clear-DnsClientCache
"""

        return rf"""
$ErrorActionPreference = 'Stop'
$marker = '{NRPT_COMMENT}'
$display = '{NRPT_DISPLAY_NAME}'
$rules = @(Get-DnsClientNrptRule | Where-Object {{ $_.Comment -eq $marker -and $_.DisplayName -eq $display }})
if ($rules.Count -gt 1) {{
    foreach ($old in ($rules | Select-Object -Skip 1)) {{
        Remove-DnsClientNrptRule -Name $old.Name -Force
    }}
    $rules = @($rules[0])
}}
if ($rules.Count -eq 0) {{
    $rule = Add-DnsClientNrptRule -Namespace '.' -NameServers @('127.0.0.1', '::1') -DisplayName $display -Comment $marker -PassThru
}} else {{
    $rule = $rules[0]
    $hasV4 = @($rule.NameServers) -contains '127.0.0.1'
    $hasV6 = @($rule.NameServers) -contains '::1'
    $hasRoot = @($rule.Namespace) -contains '.'
    if (-not ($hasV4 -and $hasV6 -and $hasRoot)) {{
        Remove-DnsClientNrptRule -Name $rule.Name -Force
        $rule = Add-DnsClientNrptRule -Namespace '.' -NameServers @('127.0.0.1', '::1') -DisplayName $display -Comment $marker -PassThru
    }}
}}
Clear-DnsClientCache
[Console]::Out.Write($rule.Name)
"""

    def apply(self) -> bool:
        """Route Windows DNS through localhost and disable browser DoH."""
        if os.name != "nt":
            return False
        if not self._is_admin():
            raise WindowsDNSConfigurationError(
                "Cần chạy Agent/Windows Service với quyền Administrator để áp dụng lọc DNS toàn hệ thống."
            )

        state = self._read_state()
        backups = list(state.get("registry", []))
        backed_up = {
            (item.get("key"), item.get("name") or "DnsOverHttpsMode")
            for item in backups
            if isinstance(item, dict)
        }
        # Also migrate older state files, which only backed up Chrome and Edge.
        for item in self._capture_browser_doh_values():
            identity = (item.get("key"), item.get("name"))
            if identity not in backed_up:
                backups.append(item)
                backed_up.add(identity)
        state["registry"] = backups
        # Persist restoration data before changing Windows settings.
        self._write_state(state)

        try:
            self._set_browser_doh_off()
            output = self._run_powershell(self._nrpt_script()).splitlines()
            if not output or not output[-1].strip():
                raise WindowsDNSConfigurationError(
                    "Windows không trả về ID của NRPT rule."
                )
            state["nrpt_managed"] = True
            state["nrpt_rule_name"] = output[-1].strip()
            self._write_state(state)
            return True
        except Exception:
            # Remove our NRPT rule and restore browser settings if setup was partial.
            try:
                self.restore()
            except Exception:
                pass
            raise

    def flush_cache(self):
        if os.name == "nt":
            self._run_powershell(
                "$ErrorActionPreference = 'Stop'; Clear-DnsClientCache"
            )

    def restore(self) -> bool:
        """Remove the OpenGuard Kids NRPT rule and restore prior browser policy."""
        if os.name != "nt":
            return False
        if not self.state_path.exists() and not self._is_admin():
            return False
        if not self._is_admin():
            raise WindowsDNSConfigurationError(
                "Cần quyền Administrator để khôi phục cấu hình DNS của Windows."
            )

        state = self._read_state()
        self._run_powershell(self._nrpt_script(remove=True))
        self._restore_browser_doh(state)
        try:
            self.state_path.unlink()
        except FileNotFoundError:
            pass
        return True
    def get_upstream_dns_servers(self) -> list[str]:
        """
        Lấy DNS IPv4 của các card mạng đang có default route.
        Phải gọi trước apply() để tránh dùng nhầm DNS localhost.
        """
        if os.name != "nt":
            return []

        script = r"""
            $ErrorActionPreference = 'Stop'

            # Lấy các default route IPv4 đang thực sự hoạt động.
            $routes = @(
                Get-NetRoute `
                    -AddressFamily IPv4 `
                    -DestinationPrefix '0.0.0.0/0' `
                    -PolicyStore ActiveStore `
                    -ErrorAction SilentlyContinue
            )

            $candidates = foreach ($route in $routes) {
                $adapter = Get-NetAdapter `
                    -InterfaceIndex $route.InterfaceIndex `
                    -ErrorAction SilentlyContinue

                $ipInterface = Get-NetIPInterface `
                    -InterfaceIndex $route.InterfaceIndex `
                    -AddressFamily IPv4 `
                    -ErrorAction SilentlyContinue

                if (
                    $adapter -and
                    $adapter.Status -eq 'Up' -and
                    $ipInterface
                ) {
                    [PSCustomObject]@{
                        InterfaceIndex = [int]$route.InterfaceIndex
                        RouteMetric = [int]$route.RouteMetric
                        InterfaceMetric = [int]$ipInterface.InterfaceMetric
                    }
                }
            }

            # Chọn duy nhất interface có tổng metric thấp nhất.
            $best = $candidates |
                Sort-Object {
                    $_.RouteMetric + $_.InterfaceMetric
                } |
                Select-Object -First 1

            if ($null -eq $best) {
                throw "Không tìm thấy card mạng IPv4 có default route đang hoạt động."
            }

            # Chỉ lấy DNS server của interface được Windows ưu tiên.
            $entries = @(
                Get-DnsClientServerAddress `
                    -InterfaceIndex $best.InterfaceIndex `
                    -AddressFamily IPv4 `
                    -ErrorAction Stop
            )

            $servers = @(
                $entries |
                ForEach-Object { $_.ServerAddresses } |
                Where-Object { $_ } |
                Select-Object -Unique
            )

            ConvertTo-Json -InputObject $servers -Compress
            """

        output = self._run_powershell(script)

        try:
            values = json.loads(output or "[]")
        except json.JSONDecodeError as exc:
            raise WindowsDNSConfigurationError(
                f"Không đọc được DNS server hiện tại của Windows: {output}"
            ) from exc

        if isinstance(values, str):
            values = [values]

        if not isinstance(values, list):
            raise WindowsDNSConfigurationError(
                "Danh sách DNS server Windows không hợp lệ."
            )

        result = []

        for value in values:
            try:
                address = ipaddress.ip_address(str(value).strip())
            except ValueError:
                continue

            # DNS Proxy hiện tại sử dụng socket IPv4 cho upstream.
            if address.version != 4:
                continue

            if (
                address.is_loopback
                or address.is_unspecified
                or address.is_multicast
            ):
                continue

            normalized = str(address)

            if normalized not in result:
                result.append(normalized)

        return result


def main():
    from agent.config import settings

    manager = WindowsDNSManager(settings.data_dir / "windows_dns_state.json")
    if len(sys.argv) > 1 and sys.argv[1] == "--restore":
        manager.restore()
        print("Đã khôi phục cấu hình DNS/DoH do OpenGuard Kids quản lý.")
    else:
        manager.apply()
        print("Đã chuyển DNS Windows qua OpenGuard Kids DNS Proxy.")


if __name__ == "__main__":
    main()
