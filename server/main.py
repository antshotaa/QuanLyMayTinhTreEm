from contextlib import asynccontextmanager
from pathlib import Path
from fastapi import FastAPI
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles

from server.database import init_db
from server.routes import purge_expired_records, router


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    purge_expired_records(90)
    yield


app = FastAPI(title="OpenGuard Kids Server", lifespan=lifespan)
app.include_router(router)

DASHBOARD_DIR = Path(__file__).resolve().parent.parent / "dashboard"
if DASHBOARD_DIR.is_dir():
    app.mount("/dashboard", StaticFiles(directory=DASHBOARD_DIR, html=True), name="dashboard")

    @app.get("/", include_in_schema=False)
    async def root_redirect():
        return RedirectResponse(url="/dashboard/")
