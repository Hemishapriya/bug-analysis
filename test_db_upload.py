import requests
import sqlite3
import os
import time

URL = "http://127.0.0.1:5000/scan"
FILE_CONTENT = b"This is a test file for secure DB storage."
FILENAME = "test_db_file.txt"

def test_upload_and_check_db():
    # 1. Upload file
    files = {'file': (FILENAME, FILE_CONTENT)}
    try:
        response = requests.post(URL, files=files)
        print(f"Upload Status: {response.status_code}")
        print(f"Upload Response: {response.json()}")
    except Exception as e:
        print(f"Upload failed: {e}")
        return

    # 2. Check DB
    db_path = "secure_uploads.db"
    if not os.path.exists(db_path):
        print("Error: DB file not found!")
        return

    try:
        conn = sqlite3.connect(db_path)
        c = conn.cursor()
        c.execute("SELECT filename, content, risk_level FROM uploads WHERE filename=?", (FILENAME,))
        row = c.fetchone()
        conn.close()

        if row:
            print("Success: File found in DB!")
            print(f"Filename: {row[0]}")
            print(f"Content matches: {row[1] == FILE_CONTENT}")
            print(f"Risk Level: {row[2]}")
        else:
            print("Error: File NOT found in DB.")

    except Exception as e:
        print(f"DB check failed: {e}")

if __name__ == "__main__":
    test_upload_and_check_db()
