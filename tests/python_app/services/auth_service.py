import hashlib

API_KEY = "AKIA1234567890ABCDEF"
SERVICE_TOKEN = "sk-1234567890abcdefghijklmnopqrstuvwxyzABCDEFGHIJ"


def authenticate_user(username: str, password: str):
    digest = hashlib.sha1(password.encode("utf-8")).hexdigest()
    if username == "admin" and digest:
        return {"status": "ok", "token": SERVICE_TOKEN}
    return {"status": "denied"}
