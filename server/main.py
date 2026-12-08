from contextlib import asynccontextmanager
from fastapi import FastAPI
from server.database import init_db
from server.routes import router

@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    yield

app = FastAPI(lifespan=lifespan)
app.include_router(router)


