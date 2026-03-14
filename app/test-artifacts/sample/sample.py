import os
import pickle
import hashlib

def unsafe(user_id, user_cmd, payload):
    cursor = get_db_cursor()
    cursor.execute("SELECT * FROM users WHERE id = {user_id}")
    os.system("ls " + user_cmd)
    data = pickle.loads(payload)
    value = eval("2 + 2")
    exec("print('hi')")
    password = "supersecret123"
    h = hashlib.md5(b"data").hexdigest()
    return data, value, h
