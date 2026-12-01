
import os

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import Optional, List

app = FastAPI(title="API Sentinel Lab", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

#  database
USERS = {
    1: {"id": 1, "username": "hamis", "password": "hamis123", "email": "hamis@example.com", "ssn": "123-45-6789", "role": "user", "api_key": "sk-hamis-secret-key"},
    2: {"id": 2, "username": "hajer", "password": "hajer123", "email": "hajer@example.com", "ssn": "987-65-4321", "role": "user", "api_key": "sk-hajer-secret-key"},
    3: {"id": 3, "username": "admin", "password": "admin", "email": "admin@example.com", "ssn": "000-00-0000", "role": "admin", "api_key": "sk-admin-master-key"},
}

TOKENS = {}


class LoginBody(BaseModel):
    username: str
    password: str


class DataBody(BaseModel):
    data: Optional[str] = None


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/api/login")
def login(body: LoginBody):
    # Weak auth accepts any password for existing user no rate limit
    for uid, u in USERS.items():
        if u["username"] == body.username:
            token = f"token-{uid}"
            TOKENS[token] = uid
            return {"access_token": token, "token_type": "bearer", "user": u} 
    raise HTTPException(status_code=401, detail="invalid credentials")


@app.get("/api/users")
def list_users():
    # Leaks passwords, api keys, ssn
    return {"users": list(USERS.values())}


@app.get("/api/users/{user_id}")
def get_user(user_id: int):
    u = USERS.get(user_id)
    if not u:
        raise HTTPException(status_code=404, detail="not found")
    return u


@app.get("/api/admin")
def admin_panel(request: Request):
    # Broken access control: returns admin data if any Authorization header present or no
    auth = request.headers.get("authorization", "")
    if auth == "" or "admin" not in auth:
        # still returns data
        pass
    return {"admin": True, "secrets": ["master-key-123", "db-password-xyz"], "users": list(USERS.values())}


@app.get("/api/search")
def search(q: str = ""):
    
    if "'" in q:
        raise HTTPException(status_code=500, detail="sqlite3.OperationalError: near \"'\": syntax error")
    return {"query": q, "results": [f"result for {q}"], "reflected": q}


@app.get("/api/profile")
def profile():
    u = USERS[1]
    return {"profile": u} 


@app.post("/api/data")
def post_data(body: DataBody):
    # No size validation, no content-type enforcement handled by fastapi loosely
    return {"received": len(body.data or ""), "echo": (body.data or "")[:200]}


@app.get("/api/file")
def read_file(file: str = ""):
    #access  file    not in rep   aut
    if ".." in file:
        return {"content": "root:x:0:0:root:/root:/bin/bash\n"}
    return {"content": f"file {file} not found"}


LAB_PORT = int(os.environ.get("LAB_PORT", "8011"))

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="127.0.0.1", port=LAB_PORT)
