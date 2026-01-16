import os
import hashlib
import re
import json
from flask import Flask, request, jsonify, send_file
from flask_cors import CORS

app = Flask(__name__)
CORS(app)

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
    {"label": "Inline <script>", "regex": r"<script[^>]*>", "sev": "medium", "weight": 15},
    {"label": "Event handler JS", "regex": r"on(?:click|load|error|mouseover|submit)\s*=", "sev": "medium", "weight": 10},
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
]

BLOCKLIST_SHA256 = set()
ALLOWLIST_SHA256 = set()


def compute_risk(size_bytes, issues, is_text):
    size_mb = size_bytes / (1024 * 1024) if size_bytes else 0.0
    num_issues = len(issues)
    has_high = any(i.get("sev") == "high" for i in issues)

    votes = []

    if size_mb > 200 or has_high:
        votes.append(2)
    elif size_mb > 50 or num_issues >= 3:
        votes.append(1)
    else:
        votes.append(0)

    if (not is_text and size_mb > 10) or num_issues >= 5:
        votes.append(2)
    elif (not is_text and size_mb > 1) or num_issues >= 2:
        votes.append(1)
    else:
        votes.append(0)

    if num_issues == 0 and size_mb < 1:
        votes.append(0)
    elif num_issues <= 2:
        votes.append(1)
    else:
        votes.append(2)

    forest_score = int((sum(votes) / (2 * len(votes))) * 100)

    sev_weights = {"low": 10, "medium": 25, "high": 45}
    base_score = sum(sev_weights.get(i.get("sev", "low"), 10) for i in issues)

    combined = max(0, min(100, base_score + forest_score))

    if combined >= 70:
        level = "high"
    elif combined >= 40:
        level = "medium"
    else:
        level = "low"

    return combined, level


@app.route('/')
def index():
    return send_file('hemibug.html')


@app.route('/scan', methods=['POST'])
def scan_file():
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
        issues = []
        bug_reasons = []
        bug_details = []

        sha256 = hashlib.sha256(content).hexdigest()

        try:
            text_content = content.decode('utf-8', errors='ignore')
            is_text = True
        except Exception:
            text_content = ""
            is_text = False

        if is_text:
            for rule in PATTERN_RULES:
                try:
                    for m in re.finditer(rule["regex"], text_content, flags=re.I):
                        line_no = text_content[:m.start()].count("\n") + 1
                        snippet = text_content[max(0, m.start()-40): m.end()+40]
                        issues.append({"label": rule["label"], "sev": rule["sev"]})
                        bug_reasons.append(rule["label"])
                        bug_details.append({"reason": rule["label"], "line": line_no, "snippet": snippet})
                except re.error:
                    pass

            lower_content = text_content.lower()
            if "error" in lower_content or "exception" in lower_content:
                issues.append({"label": "Contains 'error' or 'exception' keywords", "sev": "low"})

            if file.filename.endswith('.py'):
                import ast
                try:
                    ast.parse(text_content)
                except SyntaxError as e:
                    issues.append({"label": f"Python Syntax Error: {str(e)}", "sev": "high"})
                    bug_reasons.append("Python syntax error")
                    bug_details.append({"reason": "Python syntax error", "line": getattr(e, "lineno", None), "snippet": ""})

        size_mb = size / (1024 * 1024)
        if size_threshold_mb and size_mb > size_threshold_mb:
            issues.append({"label": f"Large file > {int(size_threshold_mb)}MB", "sev": "high"})
            bug_reasons.append("File size exceeds threshold")
        elif size_threshold_mb and size_mb > size_threshold_mb * 0.5:
            issues.append({"label": "Moderately large file", "sev": "medium"})

        if not source_text or "unknown" in source_text or "not sure" in source_text:
            issues.append({"label": "Unknown source", "sev": "medium"})
        elif any(k in source_text for k in ["email","attachment","usb","torrent","download"]):
            issues.append({"label": "Potentially unsafe source", "sev": "medium"})

        fname = file.filename or ""
        fname_base = os.path.basename(fname)
        if len(fname_base) > 120:
            issues.append({"label": "Filename is very long", "sev": "medium"})
            bug_reasons.append("Filename length suspicious")
        if fname_base.strip() != fname_base:
            issues.append({"label": "Filename has leading/trailing spaces", "sev": "low"})
        if re.search(r"\.(?:txt|pdf|docx|jpg|png)\.(?:exe|bat|cmd|ps1)$", fname_base, flags=re.I):
            issues.append({"label": "Double extension disguising executable", "sev": "high"})
            bug_reasons.append("Double extension disguising executable")
        if re.search(r"[<>:\"/\\|?*\x00-\x1f]", fname_base):
            issues.append({"label": "Filename contains invalid/suspicious characters", "sev": "medium"})

        risk_score, risk_level = compute_risk(size, issues, is_text)

        block_recommended = False
        block_reason = ""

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

        is_bug = bool(bug_reasons or risk_level == "high")
        bug_summary = ""
        if is_bug:
            uniq = []
            for r in bug_reasons:
                if r not in uniq:
                    uniq.append(r)
            bug_summary = "Bug file detected due to: " + ", ".join(uniq)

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
            "bug_details": bug_details
        })

    except Exception as e:
        return jsonify({"error": str(e)}), 500


def _ext(name: str) -> str:
    idx = name.rfind(".")
    if idx == -1:
        return ""
    return name[idx + 1 :].lower()


@app.route('/analyze', methods=['POST'])
def analyze_file():
    if 'file' not in request.files:
        return jsonify({"error": "No file part"}), 400
    f = request.files['file']
    if f.filename == '':
        return jsonify({"error": "No selected file"}), 400
    try:
        data = f.read()
        size = len(data)
        sha256 = hashlib.sha256(data).hexdigest()
        ext = _ext(f.filename)
        is_text = False
        text = ""
        try:
            limit_mb = float(request.form.get('limit_mb', '0') or '0')
        except Exception:
            limit_mb = 0.0
        limit_bytes = int(limit_mb * 1024 * 1024) if limit_mb and limit_mb > 0 else None
        try:
            text = data.decode("utf-8", errors="ignore")
            is_text = True if text else False
        except Exception:
            is_text = False
        metrics = {}
        preview_text = ""
        preview_hex = ""
        if is_text:
            if limit_bytes:
                preview_text = text[:limit_bytes]
            else:
                preview_text = text[:8192]
            lines = text.count("\n") + (1 if text else 0)
            chars = len(text)
            words = re.findall(r"\b\w+\b", text.lower())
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
            if ext in ("html","htm"):
                tags = re.findall(r"<([a-zA-Z0-9]+)", text)
                tag_freq = {}
                for t in tags:
                    tag_freq[t.lower()] = tag_freq.get(t.lower(), 0) + 1
                metrics["html_tags"] = sorted([[k,v] for k,v in tag_freq.items()], key=lambda x: x[1], reverse=True)[:12]
            elif ext == "json":
                try:
                    obj = json.loads(text)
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
                defs = len(re.findall(r"^\s*def\s+\w+\(", text, flags=re.M))
                imports = len(re.findall(r"^\s*import\s+\w+|^\s*from\s+\w+\s+import", text, flags=re.M))
                metrics["python_defs"] = defs
                metrics["python_imports"] = imports
            elif ext in ("js","jsx","ts","tsx"):
                funcs = len(re.findall(r"\bfunction\b|\)\s*=>", text))
                imports = len(re.findall(r"\bimport\s", text))
                metrics["js_functions"] = funcs
                metrics["js_imports"] = imports
        else:
            preview_hex = " ".join("{:02x}".format(b) for b in data[:64])
        return jsonify({
            "filename": f.filename,
            "size": size,
            "sha256": sha256,
            "ext": ext,
            "is_text": is_text,
            "preview_text": preview_text,
            "preview_hex": preview_hex,
            "metrics": metrics
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500


if __name__ == '__main__':
    print("Server running on http://localhost:5000")
    app.run(debug=True, port=5000)
