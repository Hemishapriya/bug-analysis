import os
import hashlib
import re
import json
import time
import socket
import base64
import io
import requests
import html
import sqlite3
from collections import deque
from flask import Flask, request, jsonify, send_file
from flask_cors import CORS
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
CORS(app)

# Database Configuration
DB_NAME = "secure_uploads.db"

def init_db():
    try:
        conn = sqlite3.connect(DB_NAME)
        c = conn.cursor()
        c.execute('''CREATE TABLE IF NOT EXISTS uploads
                     (id INTEGER PRIMARY KEY AUTOINCREMENT,
                      filename TEXT,
                      content BLOB,
                      sha256 TEXT,
                      risk_level TEXT,
                      timestamp REAL,
                      mime TEXT,
                      is_permanent INTEGER DEFAULT 0,
                      owner_hash TEXT)''')
        c.execute('''CREATE TABLE IF NOT EXISTS users
                     (id INTEGER PRIMARY KEY AUTOINCREMENT,
                      username TEXT UNIQUE,
                      password_hash TEXT NOT NULL,
                      created_at REAL,
                      last_login REAL)''')
        cols = {r[1] for r in c.execute("PRAGMA table_info(uploads)").fetchall()}
        if "mime" not in cols:
            c.execute("ALTER TABLE uploads ADD COLUMN mime TEXT")
        if "is_permanent" not in cols:
            c.execute("ALTER TABLE uploads ADD COLUMN is_permanent INTEGER DEFAULT 0")
        if "owner_hash" not in cols:
            c.execute("ALTER TABLE uploads ADD COLUMN owner_hash TEXT")
        conn.commit()
        conn.close()
        print(f"Database {DB_NAME} initialized successfully.")
    except Exception as e:
        print(f"Database initialization failed: {e}")

# Initialize DB on import/start
init_db()

def store_upload_securely(filename, content, sha256, risk_level, mime="application/octet-stream", permanent=False, owner_key=""):
    try:
        conn = sqlite3.connect(DB_NAME)
        c = conn.cursor()
        owner_hash = hashlib.sha256((owner_key or "anonymous").encode()).hexdigest()
        c.execute("INSERT INTO uploads (filename, content, sha256, risk_level, timestamp, mime, is_permanent, owner_hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                  (filename, content, sha256, risk_level, time.time(), mime, 1 if permanent else 0, owner_hash))
        if not permanent:
            cutoff = time.time() - 1800
            c.execute("DELETE FROM uploads WHERE timestamp < ?", (cutoff,))
        conn.commit()
        conn.close()
        return True
    except Exception as e:
        print(f"Failed to store file in DB: {e}")
        return False

@app.after_request
def add_security_headers(response):
    # CSP: Allow self, unsafe-inline for scripts/styles (required for current frontend structure), 
    # but block object-src and base-uri. 
    # Note: 'unsafe-inline' weakens CSP but is necessary without refactoring frontend to remove inline handlers/styles.
    # ideally we would move all inline JS to files and use nonces.
    csp = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline' https://fonts.googleapis.com https://cdnjs.cloudflare.com blob:; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src 'self' https://fonts.gstatic.com; "
        "img-src 'self' data: blob:; "
        "object-src 'none'; "
        "base-uri 'self'; "
        "frame-ancestors 'none';"
    )
    response.headers['Content-Security-Policy'] = csp
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'SAMEORIGIN'
    response.headers['X-XSS-Protection'] = '1; mode=block'
    response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'
    response.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'
    return response

SUSPICIOUS_PATTERNS = [
    {"pattern": "eval(", "desc": "Usage of eval() can be dangerous"},
    {"pattern": "exec(", "desc": "Usage of exec() can be dangerous"},
    {"pattern": "os.system", "desc": "System command execution detected"},
    {"pattern": "subprocess.call", "desc": "Subprocess call detected"},
    {"pattern": "rm -rf", "desc": "Destructive command 'rm -rf' detected"},
    {"pattern": "drop table", "desc": "SQL injection risk or destructive SQL"},
    {"pattern": "<script>", "desc": "Inline script tag detected"},
]

PATTERN_RULES = [
    # XSS Patterns
    {"label": "Inline <script>", "regex": r"<script[^>]*>", "sev": "high", "weight": 20},
    {"label": "Event handler JS", "regex": r"on(?:click|load|error|mouseover|submit|focus|blur|change|dblclick|keydown|keypress|keyup|mousedown|mousemove|mouseout|mouseup|resize|scroll|select|unload)\s*=", "sev": "high", "weight": 15},
    {"label": "Javascript URI", "regex": r"javascript\s*:", "sev": "high", "weight": 20},
    {"label": "VBScript URI", "regex": r"vbscript\s*:", "sev": "high", "weight": 20},
    {"label": "XSS Alert/Prompt", "regex": r"\b(alert|prompt|confirm)\s*\(", "sev": "medium", "weight": 12},
    {"label": "Iframe usage", "regex": r"<iframe[^>]*>", "sev": "medium", "weight": 15},
    
    # SQL Injection Patterns
    {"label": "SQL Injection (UNION SELECT)", "regex": r"\bunion\s+select\b", "sev": "high", "weight": 25},
    {"label": "SQL Injection (OR 1=1)", "regex": r"\bor\s+1\s*=\s*1\b", "sev": "high", "weight": 25},
    {"label": "SQL Injection (DROP TABLE)", "regex": r"\bdrop\s+table\b", "sev": "high", "weight": 25},
    {"label": "SQL Injection (INSERT INTO)", "regex": r"\binsert\s+into\b", "sev": "medium", "weight": 15},
    {"label": "SQL Injection (UPDATE SET)", "regex": r"\bupdate\s+.*\s+set\b", "sev": "medium", "weight": 15},
    {"label": "SQL Injection (DELETE FROM)", "regex": r"\bdelete\s+from\b", "sev": "high", "weight": 20},
    {"label": "SQL Injection (Comment --)", "regex": r"--", "sev": "low", "weight": 5},
    {"label": "SQL Injection (Comment /* */)", "regex": r"/\*.*\*/", "sev": "low", "weight": 5},
    
    # CSRF / Phishing Patterns
    {"label": "External Form Action (Possible CSRF)", "regex": r"<form[^>]+action\s*=\s*['\"]https?://", "sev": "medium", "weight": 15},
    
    # Existing & Other Patterns
    {"label": "eval()", "regex": r"\beval\s*\(", "sev": "high", "weight": 18},
    {"label": "new Function()", "regex": r"new\s+Function\s*\(", "sev": "medium", "weight": 15},
    {"label": "document.write()", "regex": r"document\s*\.\s*write\s*\(", "sev": "medium", "weight": 10},
    {"label": "window.location assignment", "regex": r"window\s*\.\s*location\s*=\s*['\"]", "sev": "low", "weight": 8},
    {"label": "Base64 decode suspicious", "regex": r"atob\s*\(|Buffer\s*\.\s*from\s*\(\s*['\"][A-Za-z0-9+/=]{20,}['\"]", "sev": "medium", "weight": 12},
    {"label": "XHR/fetch external", "regex": r"fetch\s*\(\s*['\"][^'\"]+:\/\/", "sev": "low", "weight": 8},
    {"label": "Crypto miner keyword", "regex": r"coinhive|xmrig", "sev": "high", "weight": 22},
    {"label": "Remove recursively", "regex": r"rm\s+-rf\s+\/?|del\s+\/s\s+\/q", "sev": "high", "weight": 25},
    {"label": "PowerShell encoded", "regex": r"powershell\s+-enc\s+[A-Za-z0-9+/=]{10,}", "sev": "high", "weight": 22},
    {"label": "Regedit modification", "regex": r"reg\s+add\s+HK", "sev": "medium", "weight": 12},
    {"label": "exec on input", "regex": r"exec\s*\(.*input\s*\(", "sev": "high", "weight": 18},
    {"label": "pickle load", "regex": r"pickle\s*\.\s*loads?\s*\(", "sev": "medium", "weight": 12},
    {"label": "Office macro AutoOpen", "regex": r"AutoOpen|Document_Open", "sev": "high", "weight": 20},
    {"label": "Hardcoded Flask SECRET_KEY", "regex": r"SECRET_KEY\s*=\s*['\"][^'\"]{8,}['\"]", "sev": "high", "weight": 24},
    {"label": "Hardcoded DB credentials", "regex": r"SQLALCHEMY_DATABASE_URI\s*=\s*['\"][^'\"]*://[^'\"]+@[^'\"]+['\"]", "sev": "high", "weight": 24},
    {"label": "C insecure functions", "regex": r"\b(gets|strcpy|strcat|sprintf)\s*\(", "sev": "high", "weight": 22},
    {"label": "C system()", "regex": r"\bsystem\s*\(", "sev": "high", "weight": 22},
    {"label": "Java Runtime.exec", "regex": r"Runtime\s*\.?\s*getRuntime\s*\(\)\s*\.?\s*exec\s*\(", "sev": "high", "weight": 22},
    {"label": "Java SQL concat", "regex": r"execute(?:Query|Update)\s*\(\s*\".*\"\s*\+", "sev": "medium", "weight": 18},
    {"label": "JS innerHTML assignment", "regex": r"\.innerHTML\s*=", "sev": "medium", "weight": 12},
    {"label": "Hardcoded credential keyword", "regex": r"\b(api[_-]?key|secret|password|token)\b\s*=\s*['\"][^'\"]+['\"]", "sev": "high", "weight": 24},
    {"label": "Prompt Injection", "regex": r"ignore\s+previous\s+instructions|system\s+prompt", "sev": "high", "weight": 25},
]

FIX_SUGGESTIONS = {
    "Inline <script>": {
        "desc": "XSS Risk: Avoid inline scripts. Use external JS and implement Content Security Policy (CSP).",
        "fixed_code": "<script src=\"/static/app.js\"></script>\n<!-- And enable CSP header: default-src 'self' -->"
    },
    "Event handler JS": {
        "desc": "XSS Risk: Avoid inline event handlers. Use addEventListener in external JS.",
        "fixed_code": "document.getElementById('btn').addEventListener('click', handler);"
    },
    "Javascript URI": {
        "desc": "XSS Risk: Avoid javascript: URIs. Use event listeners.",
        "fixed_code": "<a href=\"#\" id=\"link\">Click me</a>\n// JS: document.getElementById('link').addEventListener..."
    },
    "VBScript URI": {
        "desc": "XSS Risk: Avoid vbscript: URIs. Deprecated and unsafe.",
        "fixed_code": "// Remove VBScript usage"
    },
    "XSS Alert/Prompt": {
        "desc": "Potential XSS payload or intrusive prompt. Remove if not intended.",
        "fixed_code": "// Remove alert/prompt calls in production"
    },
    "Iframe usage": {
        "desc": "Risk of clickjacking or loading malicious content. Use sandbox attribute.",
        "fixed_code": "<iframe sandbox=\"allow-scripts\" src=\"...\"></iframe>"
    },
    "SQL Injection (UNION SELECT)": {
        "desc": "SQL Injection: Use parameterized queries/prepared statements.",
        "fixed_code": "cursor.execute(\"SELECT * FROM users WHERE id = ?\", (user_id,))"
    },
    "SQL Injection (OR 1=1)": {
        "desc": "SQL Injection: Use parameterized queries/prepared statements.",
        "fixed_code": "cursor.execute(\"SELECT * FROM users WHERE name = ?\", (name,))"
    },
    "SQL Injection (DROP TABLE)": {
        "desc": "SQL Injection/Destructive: Validate input and use least-privilege DB accounts.",
        "fixed_code": "// Ensure DB user cannot drop tables"
    },
    "SQL Injection (INSERT INTO)": {
        "desc": "SQL Injection: Use parameterized queries.",
        "fixed_code": "cursor.execute(\"INSERT INTO table (col) VALUES (?)\", (val,))"
    },
    "SQL Injection (UPDATE SET)": {
        "desc": "SQL Injection: Use parameterized queries.",
        "fixed_code": "cursor.execute(\"UPDATE table SET col = ?\", (val,))"
    },
    "SQL Injection (DELETE FROM)": {
        "desc": "SQL Injection: Use parameterized queries.",
        "fixed_code": "cursor.execute(\"DELETE FROM table WHERE id = ?\", (id,))"
    },
    "External Form Action (Possible CSRF)": {
        "desc": "CSRF Risk: Ensure forms post to trusted domains. Use CSRF tokens.",
        "fixed_code": "<form action=\"/local-endpoint\" method=\"POST\">\n<input type=\"hidden\" name=\"csrf_token\" value=\"{{ csrf_token() }}\">"
    },
    "Prompt Injection": {
        "desc": "AI Safety: Detect and block prompt injection attempts.",
        "fixed_code": "# Validate and sanitize user input before sending to LLM"
    },
    "eval()": {
        "desc": "Do not use eval. Parse or explicitly map functions.",
        "fixed_code": "const safe = JSON.parse(input)"
    },
    "document.write()": {
        "desc": "Avoid document.write; manipulate the DOM safely.",
        "fixed_code": "document.getElementById('id').textContent = text"
    },
    "JS innerHTML assignment": {
        "desc": "Avoid assigning raw HTML from untrusted sources.",
        "fixed_code": "el.textContent = userInput"
    },
    "Hardcoded Flask SECRET_KEY": {
        "desc": "Load secret from environment or .env, not hardcoded.",
        "fixed_code": "from dotenv import load_dotenv\nimport os\nload_dotenv()\napp.config['SECRET_KEY'] = os.environ.get('SECRET_KEY') or os.urandom(24).hex()"
    },
    "Hardcoded DB credentials": {
        "desc": "Use environment variables for database credentials.",
        "fixed_code": "from dotenv import load_dotenv\nimport os\nload_dotenv()\napp.config['SQLALCHEMY_DATABASE_URI'] = os.environ.get('DATABASE_URL')"
    },
    "C insecure functions": {
        "desc": "Replace unsafe C functions with bounded alternatives.",
        "fixed_code": "fgets(buf, sizeof(buf), stdin);\nstrncpy(dst, src, sizeof(dst)-1);\nsnprintf(buf, sizeof(buf), \"%s\", src);"
    },
    "C system()": {
        "desc": "Avoid system(); use safe APIs and validate inputs.",
        "fixed_code": "// remove system() and implement safe subprocess handling"
    },
    "Java Runtime.exec": {
        "desc": "Validate inputs and prefer ProcessBuilder with arguments.",
        "fixed_code": "ProcessBuilder pb = new ProcessBuilder(\"cmd\", \"/c\", \"dir\");\npb.redirectErrorStream(true);\nProcess p = pb.start();"
    },
    "Java SQL concat": {
        "desc": "Use prepared statements instead of string concatenation.",
        "fixed_code": "PreparedStatement ps = conn.prepareStatement(\"SELECT * FROM users WHERE id=?\");\nps.setInt(1, id);"
    },
    "Hardcoded credential keyword": {
        "desc": "Move credentials to environment or secrets manager.",
        "fixed_code": "secret = os.environ.get('SECRET')"
    }
}

BLOCKLIST_SHA256 = set()
ALLOWLIST_SHA256 = set()

app.config["MAX_CONTENT_LENGTH"] = 50 * 1024 * 1024
SECURITY_CFG = {
    "allowed_exts": {"py","js","jsx","ts","tsx","java","c","h","cpp","html","htm","css","json","md","txt"},
    "blocked_exts": {"exe","dll","sys","bat","cmd","ps1","msi","apk","dmg","pkg","app"},
    "archive_exts": {"zip","7z","rar","tar","gz","tgz","bz2"},
    "non_code_exts": {"pdf", "docx", "doc", "xlsx", "xls", "pptx", "ppt", "jpg", "jpeg", "png", "gif", "bmp", "tiff", "odt", "ods", "odp"},
    "rate_window_sec": 60,
    "rate_max": 90,
}

def _validate_username(username: str):
    if not isinstance(username, str):
        return "", "Username must contain only alphabets (A-Z or a-z)."
    username = username.strip()
    if len(username) < 3 or len(username) > 50:
        return "", "Username must be between 3 and 50 characters."
    if not re.fullmatch(r"[A-Za-z]+", username):
        return "", "Username must contain only alphabets (A-Z or a-z)."
    return username, ""

def _validate_password(password: str):
    if not isinstance(password, str):
        return "", "Password must be 8-256 characters."
    if len(password) < 8 or len(password) > 256:
        return "", "Password must be 8-256 characters."
    if not re.search(r"[A-Za-z]", password) or not re.search(r"\d", password) or not re.search(r"[^A-Za-z0-9]", password):
        return "", "Weak password: use alphabets, numbers and special characters."
    return password, ""


def analyze_image(content: bytes, filename: str = ""):
    result = {
        "is_image": False,
        "ext": "",
        "format": "",
        "ai_suspected": False,
        "stego_suspected": False,
        "hidden_text": "",
        "classification": "",
        "reasons": [],
    }
    if not content:
        return result
    name = filename or ""
    m = re.search(r"\.([A-Za-z0-9]+)$", name)
    ext = m.group(1).lower() if m else ""
    if ext not in ("jpg", "jpeg", "png"):
        return result
    result["is_image"] = True
    result["ext"] = ext
    result["classification"] = "normal image"
    reasons = []
    try:
        lower_bytes = content.lower()
    except Exception:
        lower_bytes = b""
    if lower_bytes and b"quickstego" in lower_bytes:
        result["stego_suspected"] = True
        reasons.append("QuickStego marker found in image data")
    if ext in ("jpg", "jpeg"):
        marker = content.rfind(b"\xff\xd9")
        if marker != -1:
            trailing = len(content) - (marker + 2)
            if trailing > 2048:
                result["stego_suspected"] = True
                reasons.append("Extra data after JPEG end marker")
    elif ext == "png":
        idx = content.rfind(b"IEND")
        if idx != -1:
            end = idx + 8
            trailing = len(content) - end
            if trailing > 2048:
                result["stego_suspected"] = True
                reasons.append("Extra data after PNG IEND chunk")
    try:
        from PIL import Image, ExifTags
        bio = io.BytesIO(content)
        img = Image.open(bio)
        result["format"] = (img.format or "").upper()
        w, h = img.size
        exif = {}
        try:
            raw_exif = img.getexif()
            for tag_id, val in raw_exif.items():
                key = ExifTags.TAGS.get(tag_id, str(tag_id))
                exif[key] = str(val).lower()
        except Exception:
            exif = {}
        text_parts = []
        for v in exif.values():
            text_parts.append(v)
        joined = " ".join(text_parts)
        ai_markers = [
            "midjourney",
            "stable diffusion",
            "stability.ai",
            "dall-e",
            "openai",
            "novelai",
            "leonardo",
            "generative",
            "ai generated",
            "ai-generated",
        ]
        if any(mrk in joined for mrk in ai_markers):
            result["ai_suspected"] = True
            reasons.append("EXIF metadata suggests AI-generated image")
        else:
            model = exif.get("Model", "")
            make = exif.get("Make", "")
            if not model and not make and w >= 1024 and h >= 1024:
                result["ai_suspected"] = True
                reasons.append("No camera EXIF and high resolution")
        
        # --- LSB Extraction (Quick Stego Style) ---
        img_rgba = img.convert("RGBA")
        pixels = list(img_rgba.getdata())
        bits = ""
        # Extract LSB from each channel of each pixel
        # Quick Stego usually hides text bit by bit
        for i in range(min(len(pixels), 3000)):
            for channel in range(3): # R, G, B
                bits += str(pixels[i][channel] & 1)
        
        # Convert bits to characters
        chars = []
        for i in range(0, len(bits), 8):
            byte_str = bits[i:i+8]
            if len(byte_str) == 8:
                char_code = int(byte_str, 2)
                if 32 <= char_code <= 126: # Printable
                    chars.append(chr(char_code))
                else:
                    chars.append("\x00")
        
        extracted = "".join(chars)
        # Look for sequences of printable text at least 5 chars long
        found_text = re.findall(r'[ -~]{5,}', extracted)
        if found_text:
            # Join fragments and clean up
            hidden = " ".join(found_text).strip()
            # Heuristic: if more than 30% of characters are printable and it's long enough
            if len(hidden) > 6:
                result["hidden_text"] = hidden[:400]
                result["stego_suspected"] = True
                reasons.append("Hidden text detected in image pixels (LSB steganography)")
                
                # Malicious check
                malicious = ["<script", "eval(", "exec(", "javascript:", "os.system", "subprocess", "cmd.exe", "/bin/sh"]
                if any(p in hidden.lower() for p in malicious):
                    reasons.append("Malicious script/command detected in hidden text")
                    result["classification"] = "bug image"

    except Exception as e:
        print(f"Image analysis error: {e}")
        pass
    
    if result["ai_suspected"] or result["stego_suspected"]:
        result["classification"] = "bug image"
    else:
        result["classification"] = "normal image"
    result["reasons"] = reasons
    return result

QUARANTINE_DIR = os.path.join(os.path.dirname(__file__), "quarantine")
RATE_STORE = {}

VT_API_KEY = '350373a564c31a904ce25f2e5911e36e15afe02d15fb94497bc89b2ccb61060a'

@app.route('/check_url', methods=['POST'])
def check_url():
    data = request.get_json()
    url_to_check = data.get('url', '')
    if not url_to_check:
        return jsonify({"error": "Please enter a URL."}), 400

    issues = []
    risk_score = 0
    is_safe = True
    
    # 0. Deep URL Inspection Algorithm (Heuristics)
    suspicious_tlds = ['.xyz', '.top', '.club', '.info', '.cn', '.ru', '.tk', '.gq', '.ml', '.work', '.click', '.loan', '.men', '.surf']
    ip_regex = r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}'
    phishing_keywords = ['login', 'verify', 'update', 'secure', 'account', 'banking', 'paypal', 'apple-id', 'microsoft-verify', 'signin', 'confirm', 'wallet', 'crypto', 'support', 'service']
    
    from urllib.parse import urlparse, parse_qs
    try:
        target_url = url_to_check
        if not target_url.startswith(('http://', 'https://')):
            target_url = 'http://' + target_url
            
        parsed = urlparse(target_url)
        domain = parsed.netloc.split(':')[0] # remove port
        path_query = parsed.path + parsed.query
        
        # 0.1 IP Check
        if re.match(ip_regex, domain):
            issues.append({"label": "IP address used as domain (Suspicious)", "sev": "high"})
            risk_score += 40

        # 0.2 TLD Check
        if any(domain.endswith(tld) for tld in suspicious_tlds):
            issues.append({"label": f"Suspicious TLD detected ({domain.split('.')[-1]})", "sev": "medium"})
            risk_score += 25
            
        # 0.3 Length Check
        if len(domain) > 60:
             issues.append({"label": "Unusually long domain name", "sev": "medium"})
             risk_score += 15

        # 0.4 Credentials in URL
        if '@' in target_url:
             issues.append({"label": "Authentication credentials in URL", "sev": "high"})
             risk_score += 30

        # 0.5 Keyword Check (Phishing Indicators)
        lower_url = target_url.lower()
        found_keywords = []
        for keyword in phishing_keywords:
            # Check if keyword is in URL but NOT in the main domain part (e.g. paypal.com is fine, paypal-verify.com is suspicious)
            if keyword in lower_url:
                # If the domain is exactly the keyword + .com/.org/etc, it's likely legit (e.g. paypal.com)
                # But if it's in a subdomain or path, flag it.
                is_legit_domain = False
                parts = domain.split('.')
                if len(parts) >= 2 and parts[-2] == keyword:
                     is_legit_domain = True
                
                if not is_legit_domain:
                    found_keywords.append(keyword)

        if found_keywords:
            issues.append({"label": f"Phishing keywords found: {', '.join(found_keywords)}", "sev": "high"})
            risk_score += 20 * len(found_keywords)

        # 0.6 Subdomain Depth
        subdomains = domain.split('.')
        # Remove TLD and SLD (e.g. .co.uk is 2, .com is 1) - simplifying to just count dots
        if len(subdomains) > 3:
            issues.append({"label": "Excessive subdomains (Cybersquatting risk)", "sev": "medium"})
            risk_score += 15

        # 0.7 Punycode / Homograph
        if 'xn--' in domain:
            issues.append({"label": "Punycode domain detected (Potential Homograph Attack)", "sev": "high"})
            risk_score += 35

        # 0.8 Open Redirect
        if 'http' in parsed.query or '//' in parsed.query:
             issues.append({"label": "Potential Open Redirect parameter", "sev": "medium"})
             risk_score += 20

        # 0.9 Non-Standard Port
        if ':' in parsed.netloc:
            port = parsed.netloc.split(':')[1]
            if port not in ('80', '443'):
                issues.append({"label": f"Non-standard port {port} used", "sev": "medium"})
                risk_score += 20
                 
    except Exception as e:
        issues.append({"label": f"Heuristic check failed: {str(e)}", "sev": "low"})

    # 1. HTTP vs HTTPS check (Refined)
    if url_to_check.startswith("http://"):
        issues.append({"label": "Protocol is HTTP (Unencrypted)", "sev": "high"})
        risk_score += 40 # Reduced slightly to allow other factors to weigh in
    elif url_to_check.startswith("https://"):
        # HTTPS is good, but doesn't mean safe.
        # We don't reduce risk score, just log it.
        issues.append({"label": "Protocol is HTTPS (Encrypted)", "sev": "low"})
        # Check for SSL strip / mixed content could go here if we fetched content
    
    # 2. IP Resolution
    
    # 2. IP Resolution
    ip_address = "Unknown"
    try:
        domain = url_to_check.split("//")[-1].split("/")[0]
        ip_address = socket.gethostbyname(domain)
        issues.append({"label": f"Resolved IP: {ip_address}", "sev": "low"})
    except Exception as e:
        issues.append({"label": f"DNS Resolution failed: {str(e)}", "sev": "medium"})

    # 3. VirusTotal Check
    vt_stats = "No analysis available"
    try:
        # Base64 encode the URL and remove any padding (=)
        encoded_url = base64.urlsafe_b64encode(url_to_check.encode()).decode().strip("=")
        vt_url = f'https://www.virustotal.com/api/v3/urls/{encoded_url}'
        
        headers = {
            'x-apikey': VT_API_KEY
        }
        
        response = requests.get(vt_url, headers=headers)
        
        if response.status_code == 200:
            json_data = response.json()
            if 'data' in json_data:
                stats = json_data['data'].get('attributes', {}).get('last_analysis_stats', {})
                vt_stats = str(stats)
                
                malicious = stats.get('malicious', 0)
                suspicious = stats.get('suspicious', 0)
                
                if malicious > 0:
                    issues.append({"label": f"VirusTotal: {malicious} vendors flagged as malicious", "sev": "high"})
                    risk_score += 50
                    is_safe = False
                if suspicious > 0:
                    issues.append({"label": f"VirusTotal: {suspicious} vendors flagged as suspicious", "sev": "medium"})
                    risk_score += 20
                    is_safe = False
                
                # Add formatted stats to issues for visibility
                issues.append({"label": f"VT Stats: {malicious} malicious, {suspicious} suspicious", "sev": "low" if malicious==0 else "high"})
            else:
                issues.append({"label": "VirusTotal: No scan data found", "sev": "medium"})
        else:
            # Don't fail the whole check if VT fails, just log it
            issues.append({"label": f"VirusTotal API Error: {response.status_code}", "sev": "medium"})
            
    except Exception as e:
        issues.append({"label": f"VirusTotal Check Failed: {str(e)}", "sev": "medium"})

    risk_score = min(100, risk_score)
    is_safe = risk_score < 50 # Update safety threshold based on combined score
    
    return jsonify({
        "is_safe": is_safe,
        "risk_score": risk_score,
        "issues": issues,
        "ip_address": ip_address,
        "vt_stats": vt_stats
    })

def _client_ip():
    return request.headers.get("X-Forwarded-For", "").split(",")[0].strip() or request.remote_addr or "unknown"

def _rate_limited(key: str) -> bool:
    now = time.time()
    window = SECURITY_CFG["rate_window_sec"]
    q = RATE_STORE.get(key)
    if q is None:
        q = deque()
        RATE_STORE[key] = q
    while q and now - q[0] > window:
        q.popleft()
    if len(q) >= SECURITY_CFG["rate_max"]:
        return True
    q.append(now)
    return False

def _safe_name(name: str) -> str:
    base = os.path.basename(name or "")
    base = re.sub(r"[^A-Za-z0-9._-]", "_", base)
    return base[:140] or "file"

def _detect_mime(content: bytes, filename: str) -> str:
    if len(content) >= 8 and content[:8] == b'\x89PNG\r\n\x1a\n':
        return "image/png"
    name = (filename or "").lower()
    if name.endswith(".jpg") or name.endswith(".jpeg"):
        return "image/jpeg"
    if name.endswith(".gif"):
        return "image/gif"
    if name.endswith(".pdf"):
        return "application/pdf"
    return "application/octet-stream"
def quarantine_file(filename: str, content: bytes, meta: dict) -> str:
    try:
        if not os.path.isdir(QUARANTINE_DIR):
            os.makedirs(QUARANTINE_DIR, exist_ok=True)
        sha = hashlib.sha256(content).hexdigest()
        safe = _safe_name(filename)
        base = f"{safe}.{sha[:12]}"
        fpath = os.path.join(QUARANTINE_DIR, base)
        with open(fpath, "wb") as f:
            f.write(content[:min(len(content), 10 * 1024 * 1024)])
        with open(fpath + ".json", "w", encoding="utf-8") as jf:
            jf.write(json.dumps(meta, ensure_ascii=False))
        return fpath
    except Exception:
        return ""


def compute_risk(size_bytes, issues, is_text, source_text=""):
    size_mb = size_bytes / (1024 * 1024) if size_bytes else 0.0
    
    # User specified criteria for High Risk / Bug:
    # 1. Very long file
    # 2. Improper file saving / Improper location
    # 3. Malicious content inside the file
    
    # Factor 1: Malicious Content
    # We use a Random Forest inspired voting system
    
    high_sev_issues = [i for i in issues if i.get("sev") == "high"]
    med_sev_issues = [i for i in issues if i.get("sev") == "medium"]
    
    has_malicious_content = len(high_sev_issues) > 0
    has_suspicious_content = len(med_sev_issues) > 0
    
    # Factor 2: Very Long File
    # Defining "Very Long" as > 50MB (Adjustable)
    is_very_long = size_mb > 50
    
    # Factor 3: Improper Location / Saving
    # inferred from source_text or if the file path suggests temp/hidden locations
    is_improper_location = False
    if source_text:
        src_lower = source_text.lower()
        if any(x in src_lower for x in ["temp", "tmp", "cache", "recycle", "trash", "unknown"]):
            is_improper_location = True
            
    # --- Random Forest Simulation (Ensemble of Decision Trees) ---
    
    # Tree 1: Content Severity Focus
    tree1_score = 0
    if has_malicious_content:
        tree1_score = 100
    elif has_suspicious_content and len(med_sev_issues) >= 3:
        tree1_score = 60
    elif has_suspicious_content:
        tree1_score = 30
    else:
        tree1_score = 0
        
    # Tree 2: Environmental/Physical Attributes (Size & Location)
    tree2_score = 0
    if is_very_long and is_improper_location:
        tree2_score = 90
    elif is_very_long:
        tree2_score = 50
    elif is_improper_location:
        tree2_score = 40
    else:
        tree2_score = 0
        
    # Tree 3: Combination / Interaction
    tree3_score = 0
    if has_malicious_content and (is_very_long or is_improper_location):
        tree3_score = 100
    elif has_suspicious_content and is_improper_location:
        tree3_score = 70
    else:
        tree3_score = tree1_score * 0.5 # Fallback to content score
        
    # Aggregation (Weighted Average)
    # Content is king (60%), Environment is secondary (40%)
    final_score = (tree1_score * 0.6) + (tree2_score * 0.2) + (tree3_score * 0.2)
    
    # Final Classification Rules
    # "it should say buh and high only if it is very long file improper file saving ,improper loction,the content inside the file is malicious"
    
    level = "low"
    
    # Strict High/Bug Criteria
    if has_malicious_content:
        level = "high"
        final_score = max(final_score, 85)
    elif is_very_long and is_improper_location:
        level = "high"
        final_score = max(final_score, 75)
    elif is_very_long or is_improper_location:
        # User said "other than it should tell low and medium"
        level = "medium"
        final_score = max(final_score, 50)
    elif has_suspicious_content:
        level = "medium" 
        final_score = max(final_score, 45)
    else:
        level = "low"
        final_score = min(final_score, 25)
        
    return int(final_score), level


def detect_issues(content, filename, source_text=""):
    issues = []
    bug_reasons = []
    bug_details = []
    text_content = ""
    is_text = False

    try:
        text_content = content.decode('utf-8', errors='ignore')
        is_text = True
    except Exception:
        text_content = ""
        is_text = False

    fname_base = os.path.basename(filename or "")
    ext_match = re.search(r"\.([A-Za-z0-9]+)$", fname_base)
    ext = ext_match.group(1).lower() if ext_match else ""
    
    # Explicitly disable text scanning for non-code formats (PDF, Word, Images, etc.)
    if ext in SECURITY_CFG["non_code_exts"]:
        is_text = False
        
    if ext in SECURITY_CFG["blocked_exts"]:
        issues.append({"label": "Blocked executable type", "sev": "high"})
        bug_reasons.append("Blocked executable type")
        is_text = False
    if ext in SECURITY_CFG["archive_exts"]:
        issues.append({"label": "Archive file not allowed", "sev": "high"})
        bug_reasons.append("Archive file not allowed")
        is_text = False
    if ext and ext not in SECURITY_CFG["allowed_exts"] and ext not in SECURITY_CFG["blocked_exts"] and ext not in SECURITY_CFG["archive_exts"] and ext not in SECURITY_CFG["non_code_exts"]:
        issues.append({"label": "Unknown extension type", "sev": "medium"})

    if is_text:
        for rule in PATTERN_RULES:
            try:
                for m in re.finditer(rule["regex"], text_content, flags=re.I):
                    line_no = text_content[:m.start()].count("\n") + 1
                    snippet = text_content[max(0, m.start()-40): m.end()+40]
                    issues.append({"label": rule["label"], "sev": rule["sev"]})
                    bug_reasons.append(rule["label"])
                    fix = FIX_SUGGESTIONS.get(rule["label"], {})
                    bug_details.append({
                        "reason": rule["label"],
                        "line": line_no,
                        "snippet": snippet,
                        "fix_desc": fix.get("desc"),
                        "fixed_code": fix.get("fixed_code")
                    })
            except re.error:
                pass

        lower_content = text_content.lower()
        if "error" in lower_content or "exception" in lower_content:
            issues.append({"label": "Contains 'error' or 'exception' keywords", "sev": "low"})

        if filename.endswith('.py'):
            import ast
            try:
                ast.parse(text_content)
            except SyntaxError as e:
                issues.append({"label": f"Python Syntax Error: {str(e)}", "sev": "high"})
                bug_reasons.append("Python syntax error")
                
                lineno = getattr(e, "lineno", 0)
                snippet_line = ""
                if lineno > 0:
                    lines = text_content.splitlines()
                    if 0 <= lineno - 1 < len(lines):
                        snippet_line = lines[lineno - 1]
                        
                bug_details.append({
                    "reason": f"Syntax Error: {e.msg}", 
                    "line": lineno, 
                    "snippet": snippet_line.strip(),
                    "fix_desc": "The code contains a syntax error. Check for missing colons, parentheses, or indentation issues.",
                    "fixed_code": f"# Correct the syntax on line {lineno}.\n# Error: {e.msg}\n# {snippet_line.strip()}"
                })

    if not source_text or "unknown" in source_text or "not sure" in source_text:
        issues.append({"label": "Unknown source", "sev": "low"})
    elif any(k in source_text for k in ["email","attachment","usb","torrent","download"]):
        issues.append({"label": "Potentially unsafe source", "sev": "medium"})

    if len(fname_base) > 120:
        issues.append({"label": "Filename is very long", "sev": "low"})
        bug_reasons.append("Filename length suspicious")
    if fname_base.strip() != fname_base:
        issues.append({"label": "Filename has leading/trailing spaces", "sev": "low"})
    if re.search(r"\.(?:txt|pdf|docx|jpg|png)\.(?:exe|bat|cmd|ps1)$", fname_base, flags=re.I):
        issues.append({"label": "Double extension disguising executable", "sev": "high"})
        bug_reasons.append("Double extension disguising executable")
    if re.search(r"[<>:\"/\\|?*\x00-\x1f]", fname_base):
        issues.append({"label": "Filename contains invalid/suspicious characters", "sev": "medium"})

    return issues, bug_reasons, bug_details, is_text, text_content, ext


@app.route('/')
def index():
    return send_file('hemibug.html')


@app.route('/api/login', methods=['POST'])
def api_login():
    ip = _client_ip()
    if _rate_limited(f"login:{ip}"):
        return jsonify({"status": "error", "message": "Too many login attempts. Please wait."}), 429
    try:
        data = request.get_json(silent=True) or {}
    except Exception:
        data = {}
    raw_username = str(data.get("username", ""))
    raw_password = str(data.get("password", ""))
    username, uerr = _validate_username(raw_username)
    password, perr = _validate_password(raw_password)
    if uerr:
        return jsonify({"status": "error", "message": uerr}), 400
    if perr:
        return jsonify({"status": "error", "message": perr}), 400
    try:
        conn = sqlite3.connect(DB_NAME)
        c = conn.cursor()
        c.execute("SELECT id, password_hash FROM users WHERE username = ?", (username,))
        row = c.fetchone()
        if row is None:
            now = time.time()
            pwd_hash = generate_password_hash(password)
            c.execute(
                "INSERT INTO users (username, password_hash, created_at, last_login) VALUES (?, ?, ?, ?)",
                (username, pwd_hash, now, now),
            )
            conn.commit()
            conn.close()
            return jsonify({"status": "ok", "mode": "created"})
        user_id, pwd_hash = row
        now = time.time()
        if not check_password_hash(pwd_hash, password):
            conn.close()
            return jsonify({"status": "error", "message": "Invalid username or password."}), 400
        c.execute("UPDATE users SET last_login = ? WHERE id = ?", (now, user_id))
        conn.commit()
        conn.close()
        return jsonify({"status": "ok", "mode": "login"})
    except Exception:
        try:
            conn.close()
        except Exception:
            pass
        return jsonify({"status": "error", "message": "Authentication service unavailable."}), 500


@app.route('/scan', methods=['POST'])
def scan_file():
    ip = _client_ip()
    if _rate_limited(f"scan:{ip}"):
        return jsonify({"error": "Rate limit exceeded"}), 429
    if 'file' not in request.files:
        return jsonify({"error": "No file part"}), 400
    
    file = request.files['file']
    if file.filename == '':
        return jsonify({"error": "No selected file"}), 400

    try:
        source_text = (request.form.get('source', '') or '').strip().lower()
        try:
            size_threshold_mb = float(request.form.get('size_threshold_mb', '0') or '0')
        except Exception:
            size_threshold_mb = 0.0
        try:
            scan_bytes_mb = float(request.form.get('scan_bytes_mb', '0') or '0')
        except Exception:
            scan_bytes_mb = 0.0

        content = file.read()
        size = len(content)
        sha256 = hashlib.sha256(content).hexdigest()
        mime = _detect_mime(content, file.filename or "")

        image_analysis = None

        issues, bug_reasons, bug_details, is_text, text_content, ext = detect_issues(content, file.filename, source_text)
        fname_base = os.path.basename(file.filename or "")

        if ext in ("jpg", "jpeg", "png") or (mime or "").startswith("image/"):
            image_analysis = analyze_image(content, file.filename)
            if image_analysis.get("is_image"):
                classification = image_analysis.get("classification") or ""
                if classification == "bug image":
                    issues.append({"label": "Image classified as bug image", "sev": "medium"})
                    bug_reasons.append("Image classified as bug image")
                else:
                    issues.append({"label": "Image appears normal", "sev": "low"})
                for r in image_analysis.get("reasons", []):
                    if r and r not in bug_reasons:
                        bug_reasons.append(r)

        size_mb = size / (1024 * 1024)
        if size_threshold_mb and size_mb > size_threshold_mb:
            issues.append({"label": f"Large file > {int(size_threshold_mb)}MB", "sev": "high"})
            bug_reasons.append("File size exceeds threshold")
        elif size_threshold_mb and size_mb > size_threshold_mb * 0.5:
            issues.append({"label": "Moderately large file", "sev": "medium"})

        risk_score, risk_level = compute_risk(size, issues, is_text, source_text)

        block_recommended = False
        block_reason = ""
        quarantined = False
        quarantine_path = ""

        if sha256 in BLOCKLIST_SHA256:
            block_recommended = True
            block_reason = "Hash matches blocklist"
            issues.append({"label": "Hash is present in local blocklist", "sev": "high"})
            risk_score = max(risk_score, 95)
            risk_level = "high"
            bug_reasons.append("Hash matches local blocklist")
        elif sha256 in ALLOWLIST_SHA256 and risk_level != "high":
            block_recommended = False
            block_reason = "Hash matches allowlist"
            issues.append({"label": "Hash is present in local allowlist", "sev": "low"})
            risk_score = min(risk_score, 30)
            risk_level = "low"

        if ext in SECURITY_CFG["blocked_exts"] or ext in SECURITY_CFG["archive_exts"]:
            block_recommended = True
            if ext in SECURITY_CFG["blocked_exts"]:
                block_reason = "Executable type blocked"
            elif ext in SECURITY_CFG["archive_exts"]:
                block_reason = "Archive type blocked"
            risk_score = max(risk_score, 90)
            risk_level = "high"

        is_bug = (risk_level == "high" or block_recommended)
        bug_summary = ""
        if is_bug:
            uniq = []
            for r in bug_reasons:
                if r not in uniq:
                    uniq.append(r)
            bug_summary = "Bug file detected due to: " + ", ".join(uniq)
        else:
            if source_text != 'assistant':
                bug_details = []

        if is_bug and not bug_details:
            primary_reason = bug_reasons[0] if bug_reasons else "High risk classification"
            fix_desc = "This file is classified as high risk and treated as a bug. Avoid opening or executing it directly. Handle it only in a controlled environment or remove it if it is not expected."
            bug_details.append({
                "reason": primary_reason,
                "line": None,
                "snippet": "",
                "fix_desc": fix_desc,
                "fixed_code": ""
            })

        owner_key = request.headers.get("X-Access-Key", "") or (request.form.get("access_key", "") or "")
        permanent_flag = (request.form.get("permanent", "false").lower() == "true")
        permanent = permanent_flag or mime == "image/png"
        store_upload_securely(fname_base, content, sha256, risk_level, mime=mime, permanent=permanent, owner_key=owner_key)

        if block_recommended or risk_level == "high":
            meta = {
                "filename": fname_base,
                "sha256": sha256,
                "risk": risk_level,
                "risk_score": risk_score,
                "reasons": bug_reasons,
                "source": source_text,
                "size": size,
                "time": int(time.time())
            }
            qp = quarantine_file(fname_base, content, meta)
            if qp:
                quarantined = True
                quarantine_path = qp

        return jsonify({
            "filename": file.filename,
            "size": size,
            "type": file.content_type,
            "issues": issues,
            "risk": risk_level,
            "risk_score": risk_score,
            "sha256": sha256,
            "block_recommended": block_recommended,
            "block_reason": block_reason,
            "source": source_text,
            "is_bug": is_bug,
            "bug_summary": bug_summary,
            "bug_details": bug_details,
            "quarantined": quarantined,
            "quarantine_path": quarantine_path and os.path.basename(quarantine_path),
            "image_analysis": image_analysis,
        })

    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route('/files', methods=['GET'])
def list_files():
    key = request.headers.get("X-Access-Key", "")
    if not key:
        return jsonify({"error": "Access key required"}), 403
    ip = _client_ip()
    if _rate_limited(f"files:{ip}"):
        return jsonify({"error": "Rate limit exceeded"}), 429
    owner_hash = hashlib.sha256(key.encode()).hexdigest()
    try:
        conn = sqlite3.connect(DB_NAME)
        c = conn.cursor()
        rows = c.execute("SELECT filename, sha256, risk_level, timestamp, mime, is_permanent FROM uploads WHERE owner_hash = ?", (owner_hash,)).fetchall()
        conn.close()
        data = [{"filename": r[0], "sha256": r[1], "risk_level": r[2], "timestamp": r[3], "mime": r[4], "is_permanent": bool(r[5])} for r in rows]
        return jsonify({"files": data})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/files/<sha>/download', methods=['GET'])
def download_file(sha):
    key = request.headers.get("X-Access-Key", "")
    if not key:
        return jsonify({"error": "Access key required"}), 403
    ip = _client_ip()
    if _rate_limited(f"download:{ip}"):
        return jsonify({"error": "Rate limit exceeded"}), 429
    owner_hash = hashlib.sha256(key.encode()).hexdigest()
    try:
        conn = sqlite3.connect(DB_NAME)
        c = conn.cursor()
        row = c.execute("SELECT filename, content, risk_level, mime FROM uploads WHERE sha256 = ? AND owner_hash = ?", (sha, owner_hash)).fetchone()
        conn.close()
        if not row:
            return jsonify({"error": "Not found"}), 404
        fname, blob, risk, mime = row
        if risk == "high":
            return jsonify({"error": "Blocked due to high risk"}), 403
        from io import BytesIO
        bio = BytesIO(blob)
        bio.seek(0)
        return send_file(bio, as_attachment=True, download_name=fname, mimetype=mime)
    except Exception as e:
        return jsonify({"error": str(e)}), 500

def _ext(name: str) -> str:
    idx = name.rfind(".")
    if idx == -1:
        return ""
    return name[idx + 1 :].lower()


def generate_bug_story(filename, issues, metrics):
    story_sections = []
    
    # 1. Overview
    if not issues:
        return {"has_story": False, "story_html": "<p>No significant bugs or security issues were detected in this file. The code appears clean based on our scan patterns.</p>"}

    fname_display = html.escape(os.path.basename(filename))
    story_sections.append(f"<h3>Deep Analysis for {fname_display}</h3>")
    story_sections.append(f"<p class='story-intro'>I've analyzed <strong>{fname_display}</strong> and found {len(issues)} potential issues. Here is the breakdown from a senior developer's perspective.</p>")

    # Group issues by label to avoid repetition
    grouped_issues = {}
    for i in issues:
        lbl = i['label']
        if lbl not in grouped_issues:
            grouped_issues[lbl] = []
        grouped_issues[lbl].append(i)

    for label, items in grouped_issues.items():
        # Heuristic for "Story" based on label keywords
        root_cause = ""
        evolution = ""
        pattern_id = ""
        prevention = ""
        
        if "SQL Injection" in label:
            root_cause = "The code constructs SQL queries by concatenating strings with user input. This allows an attacker to manipulate the query structure."
            evolution = "<strong>Evolution:</strong> This pattern often appears in early prototypes where developers prioritize speed over security. It likely started as a simple `SELECT * FROM users WHERE name = '` + name + `'`. As the app grew, this insecure pattern was copy-pasted across the codebase."
            pattern_id = "<strong>Pattern:</strong> Dynamic SQL Generation (CWE-89)"
            prevention = "<strong>Prevention:</strong> Switch to <em>Parameterized Queries</em> or use an ORM (like SQLAlchemy or Django ORM) that handles escaping automatically."
            
        elif "XSS" in label or "<script>" in label or "event handler" in label.lower():
            root_cause = "The application includes untrusted data in a web page without proper validation or escaping."
            evolution = "<strong>Evolution:</strong> Initially, this might have been intended to render rich text or user-provided HTML. Over time, lack of strict output encoding policies allowed this vulnerability to persist."
            pattern_id = "<strong>Pattern:</strong> Cross-Site Scripting (XSS) (CWE-79)"
            prevention = "<strong>Prevention:</strong> Use context-sensitive output encoding (e.g., Jinja2 autoescape) and implement a Content Security Policy (CSP)."

        elif "Hardcoded" in label or "credential" in label.lower() or "secret" in label.lower():
            root_cause = "Sensitive credentials (API keys, passwords, secrets) are embedded directly in the source code."
            evolution = "<strong>Evolution:</strong> A developer likely hardcoded this for a quick local test or debugging session (`git commit -m 'quick fix'`) and forgot to remove it before pushing to the repository."
            pattern_id = "<strong>Pattern:</strong> Hardcoded Credentials (CWE-798)"
            prevention = "<strong>Prevention:</strong> Move all secrets to environment variables (`.env` files) and use a secrets manager. Rotate this key immediately as it is now compromised."

        elif "eval" in label.lower() or "exec" in label.lower():
            root_cause = "The code executes dynamic code provided by input, which is extremely dangerous."
            evolution = "<strong>Evolution:</strong> Used perhaps for a dynamic configuration feature or a 'clever' hack to parse complex data. It is a classic 'Remote Code Execution' vector."
            pattern_id = "<strong>Pattern:</strong> Code Injection / Unsafe Reflection (CWE-94)"
            prevention = "<strong>Prevention:</strong> Remove `eval()`. Use safer parsing libraries (e.g., `json.loads`) or refactor the logic to avoid dynamic execution."

        else:
            # Generic fallback for other issues
            root_cause = f"The code triggers a warning for '{html.escape(label)}'. This typically indicates a violation of best practices or a potential stability risk."
            evolution = "<strong>Evolution:</strong> Technical debt often accumulates when code quality checks are not enforced in the CI/CD pipeline."
            pattern_id = "<strong>Pattern:</strong> Code Smell / Potential Vulnerability"
            prevention = "<strong>Prevention:</strong> Review the specific line and refactor according to standard language guidelines."

        # Build the section
        story_sections.append(f"<div class='story-block'>")
        story_sections.append(f"<h4>Issue: {html.escape(label)}</h4>")
        story_sections.append(f"<p><strong>Root Cause:</strong> {root_cause}</p>")
        story_sections.append(f"<p>{evolution}</p>")
        story_sections.append(f"<p>{pattern_id}</p>")
        story_sections.append(f"<p class='prevention'>{prevention}</p>")
        story_sections.append(f"</div>")

    
    return {"has_story": True, "story_html": "\n".join(story_sections)}

@app.route('/analyze', methods=['POST'])
def analyze_file():
    ip = _client_ip()
    if _rate_limited(f"analyze:{ip}"):
        return jsonify({"error": "Rate limit exceeded"}), 429
    if 'file' not in request.files:
        return jsonify({"error": "No file part"}), 400
    f = request.files['file']
    if f.filename == '':
        return jsonify({"error": "No selected file"}), 400
    try:
        data = f.read()
        size = len(data)
        sha256 = hashlib.sha256(data).hexdigest()
        
        # Run detection
        issues, bug_reasons, bug_details, is_text, text_content, ext = detect_issues(data, f.filename)

        metrics = {}
        preview_text = ""
        preview_hex = ""
        
        if is_text:
            try:
                limit_mb = float(request.form.get('limit_mb', '0') or '0')
            except:
                limit_mb = 0.0
            limit_bytes = int(limit_mb * 1024 * 1024) if limit_mb and limit_mb > 0 else None
            
            if limit_bytes:
                preview_text = text_content[:limit_bytes]
            else:
                preview_text = text_content[:8192]
                
            lines = text_content.count("\n") + (1 if text_content else 0)
            chars = len(text_content)
            words = re.findall(r"\b\w+\b", text_content.lower())
            stop = {"the","and","or","a","an","to","of","in","on","for","with","is","it","this","that"}
            freq = {}
            for w in words:
                if w in stop:
                    continue
                freq[w] = freq.get(w, 0) + 1
            top_words = sorted(freq.items(), key=lambda x: x[1], reverse=True)[:10]
            metrics["lines"] = lines
            metrics["chars"] = chars
            metrics["words"] = len(words)
            metrics["top_words"] = [{"word": w, "count": c} for w, c in top_words]
            
            # ... existing metric logic for html/json/py/js ...
            if ext in ("html","htm"):
                tags = re.findall(r"<([a-zA-Z0-9]+)", text_content)
                tag_freq = {}
                for t in tags:
                    tag_freq[t.lower()] = tag_freq.get(t.lower(), 0) + 1
                metrics["html_tags"] = sorted([[k,v] for k,v in tag_freq.items()], key=lambda x: x[1], reverse=True)[:12]
            elif ext == "json":
                try:
                    obj = json.loads(text_content)
                    if isinstance(obj, dict):
                        keys = list(obj.keys())[:20]
                        metrics["json_keys"] = keys
                        metrics["json_type"] = "object"
                    elif isinstance(obj, list):
                        metrics["json_type"] = "array"
                        metrics["json_length"] = len(obj)
                    else:
                        metrics["json_type"] = type(obj).__name__
                except Exception:
                    metrics["json_parse_error"] = True
            elif ext == "py":
                defs = len(re.findall(r"^\s*def\s+\w+\(", text_content, flags=re.M))
                imports = len(re.findall(r"^\s*import\s+\w+|^\s*from\s+\w+\s+import", text_content, flags=re.M))
                metrics["python_defs"] = defs
                metrics["python_imports"] = imports
            elif ext in ("js","jsx","ts","tsx"):
                funcs = len(re.findall(r"\bfunction\b|\)\s*=>", text_content))
                imports = len(re.findall(r"\bimport\s", text_content))
                metrics["js_functions"] = funcs
                metrics["js_imports"] = imports
        else:
            preview_hex = " ".join("{:02x}".format(b) for b in data[:64])

        # Generate Senior Dev Story
        story_data = generate_bug_story(f.filename, issues, metrics)

        return jsonify({
            "filename": f.filename,
            "size": size,
            "sha256": sha256,
            "ext": ext,
            "is_text": is_text,
            "preview_text": preview_text,
            "preview_hex": preview_hex,
            "metrics": metrics,
            "bug_story": story_data
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500


if __name__ == '__main__':
    print("Server running on http://localhost:5000")
    app.run(debug=True, port=5000)
