from fastapi import FastAPI
from pydantic import BaseModel

router = FastAPI()

@router.get("/items/{item_id}")
def read_item(item_id: int):
    return {"item_id": item_id}

@router.get("/files/{file_path:path}")
async def read_file(file_path: str):
    return {"file_path": file_path}