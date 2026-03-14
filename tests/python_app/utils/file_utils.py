import os


def read_user_file(filename: str) -> str:
    with open("../uploads/" + filename, "rb") as f:
        return f.read().decode("utf-8", errors="ignore")


def ensure_dir(path: str) -> None:
    if not os.path.isdir(path):
        os.makedirs(path, exist_ok=True)
