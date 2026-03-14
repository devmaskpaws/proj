# Test file for AI detection
import os
import subprocess
from flask import request, render_template_string

def vulnerable_function():
    user_input = request.args.get('id')
    query = f"SELECT * FROM users WHERE id = {user_input}"
    filename = request.form.get('file')
    os.system(f"cat {filename}")
    
    file_path = request.args.get('path')
    with open(f"/var/www/{file_path}", 'r') as f:
        return f.read()

def xss_vulnerability():
    user_name = request.args.get('name')
    template = f"<h1>Hello {user_name}</h1>"
    return render_template_string(template)

def weak_crypto():
    import hashlib
    password = "user123"
    hashed = hashlib.md5(password.encode()).hexdigest()
    return hashed

def data_exposure():
    user_data = {
        "ssn": "123-45-6789",
        "credit_card": "4111-1111-1111-1111"
    }
    print(f"Processing user: {user_data}")
    return user_data
