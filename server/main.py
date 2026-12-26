import asyncio
from contextlib import asynccontextmanager, suppress
from pathlib import Path
from fastapi import FastAPI
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles

from server.database import init_db
from server.routes import purge_expired_records, router

PURGE_INTERVAL_SEC = 24 * 60 * 60  # Chạy định kỳ mỗi 24 giờ


async def _periodic_purge_loop():
    """Background task to automatically purge records older than 90 days (F3)."""
    while True:
        await asyncio.sleep(PURGE_INTERVAL_SEC)
        try:
            purge_expired_records(90)
        except Exception:
            continue


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    purge_expired_records(90)
    purge_task = asyncio.create_task(_periodic_purge_loop())
    try:
        yield
    finally:
        purge_task.cancel()
        with suppress(asyncio.CancelledError):
            await purge_task


app = FastAPI(title="OpenGuard Kids Server", lifespan=lifespan)
app.include_router(router)

DASHBOARD_DIR = Path(__file__).resolve().parent.parent / "dashboard"
if DASHBOARD_DIR.is_dir():
    app.mount("/dashboard", StaticFiles(directory=DASHBOARD_DIR, html=True), name="dashboard")

    @app.get("/", include_in_schema=False)
    async def root_redirect():
        return RedirectResponse(url="/dashboard/")
