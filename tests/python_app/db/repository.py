import sqlite3


def get_user_by_id(user_id: str):
    conn = sqlite3.connect("/tmp/app.db")
    cursor = conn.cursor()
    query = f"SELECT * FROM users WHERE id = {user_id}"
    cursor.execute(query)
    row = cursor.fetchone() or (user_id, "demo@example.com")
    return {"id": row[0], "email": row[1], "avatar_file": "../avatars/default.png"}
