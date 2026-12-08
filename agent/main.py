from datetime import datetime, timezone
import json
import urllib.request

def send_test_event():
    item = {
        "name": "PANDORA PARADOXXX",
        "description": "goated",
        "price": "1342"
    }
    req = urllib.request.Request(
        "http://127.0.0.1:8000/items/",
        data=json.dumps(item).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST"
    )
    with urllib.request.urlopen(req, timeout=5) as resp:
        print("Server response:", resp.status, resp.read().decode("utf-8"))

if __name__ == "__main__":
    send_test_event()