from pydantic import BaseModel

class LoginRequest(BaseModel):
    username: str
    password: str

def login(request: LoginRequest):
    ...