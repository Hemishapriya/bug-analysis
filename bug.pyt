from flask import Flask, request, render_template, redirect, url_for
import os

app = Flask(__name__)
app.config['UPLOAD_FOLDER'] = "uploads"
os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)


def analyze_file(file_path):
    """
    Dummy bug detection logic.
    You can replace this with your AI/ML or advanced checks.
    """
    result = {"bug": False, "reason": "Looks safe."}

    # Get file details
    file_size = os.path.getsize(file_path)
    file_name = os.path.basename(file_path).lower()

    # Rule 1: Suspicious extensions
    suspicious_ext = [".exe", ".bat", ".sh", ".js", ".vbs"]
    if any(file_name.endswith(ext) for ext in suspicious_ext):
        result["bug"] = True
        result["reason"] = "Suspicious file extension detected."
        return result

    # Rule 2: Too large
    if file_size > 5 * 1024 * 1024:  # 5 MB
        result["bug"] = True
        result["reason"] = "File too large, possible malicious payload."
        return result

    # Rule 3: Content-based scan
    with open(file_path, "rb") as f:
        content = f.read().decode(errors="ignore").lower()

        # simple suspicious keywords
        if any(keyword in content for keyword in ["import os", "system(", "exec(", "eval("]):
            result["bug"] = True
            result["reason"] = "Suspicious script/code inside file."

    return result


@app.route("/", methods=["GET", "POST"])
def index():
    if request.method == "POST":
        if "file" not in request.files:
            return redirect(request.url)

        file = request.files["file"]
        if file.filename == "":
            return redirect(request.url)

        if file:
            file_path = os.path.join(app.config['UPLOAD_FOLDER'], file.filename)
            file.save(file_path)

            analysis_result = analyze_file(file_path)
            return render_template("result.html", filename=file.filename, result=analysis_result)

    return render_template("index.html")


if __name__ == "__main__":
    app.run(debug=True)
