- Yêu cầu hệ thống
Python: Phiên bản 3.10 trở lên
Thư viện Python chính: fastapi, uvicorn, pydantic
Cơ sở dữ liệu: SQLite 3 (tích hợp sẵn trong Python)

uvicorn server.main:app --host 0.0.0.0 --port 8000 --reload