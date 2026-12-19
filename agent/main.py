from datetime import datetime, timezone
import json
import urllib.request
from agent.config import settings


def main():
    print("OpenGuard Kids Agent")
    print("--------------------")
    print(f"Server: {settings.server_url}")
    print(f"Heartbeat: {settings.heartbeat_interval}s")
    print(f"Local database: {settings.database_path}")


if __name__ == "__main__":
    main()
