# Test file for AI detection
import os
import subprocess
from flask import request, render_template_string

def vulnerable_function():
    # SQL Injection
    user_input = request.args.get("id")
    query = f"SELECT * FROM users WHERE id = {user_input}"
    
    # Command Injection
    filename = request.form.get("file")
    os.system(f"cat {filename}")
    
    # Path Traversal
    file_path = request.args.get("path")
    with open(f"/var/www/{file_path}", "r") as f:
        return f.read()

def xss_vulnerability():
    # XSS
    user_name = request.args.get("name")
    template = f"<h1>Hello {user_name}</h1>"
    return render_template_string(template)

def weak_crypto():
    # Weak hashing
    import hashlib
    password = "user123"
    hashed = hashlib.md5(password.encode()).hexdigest()
    return hashed

def data_exposure():
    # Sensitive data in logs
    user_data = {
        "ssn": "123-45-6789",
        "credit_card": "4111-1111-1111-1111"
    }
    print(f"Processing user: {user_data}")
    return user_data
