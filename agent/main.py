from datetime import datetime, timezone
import json
import urllib.request

def send_test_event():
    payload = {
        "ts": datetime.now(timezone.utc).isoformat(),
        "device_id": "dev-win11-01",
        "child_id": "child-01",
        "type": "app_start",
        "subject": "notepad.exe",
        "duration_sec": 0,
        "policy_id": "policy-v1",
    }
    req = urllib.request.Request(
        "http://127.0.0.1:8000/events",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=5) as resp:
        print("Server response:", resp.status, resp.read().decode("utf-8"))

if __name__ == "__main__":
    send_test_event()