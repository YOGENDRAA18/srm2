import pytesseract

pytesseract.pytesseract.tesseract_cmd = r"C:\Program Files\Tesseract-OCR\tesseract.exe"

from flask import Flask, render_template, request, jsonify
from PIL import Image
import pytesseract
import re
import requests
import tldextract

app = Flask(__name__)

URL_REGEX = r'https?://[^\s]+'


def analyze_url(url):
    analysis = {}

    # Basic checks
    analysis["https"] = url.startswith("https://")

    extracted = tldextract.extract(url)
    analysis["domain"] = f"{extracted.domain}.{extracted.suffix}"

    suspicious_keywords = ["login", "verify", "free", "bonus", "click", "update"]
    analysis["suspicious_keywords"] = any(k in url.lower() for k in suspicious_keywords)

    # Try fetching preview safely
    try:
        response = requests.get(url, timeout=5, headers={"User-Agent": "SafeLinkChecker"}, allow_redirects=True)
        analysis["status_code"] = response.status_code

        title_match = re.search(r'<title>(.*?)</title>', response.text, re.IGNORECASE | re.DOTALL)
        analysis["title"] = title_match.group(1).strip() if title_match else "No title found"

    except Exception as e:
        analysis["status_code"] = "Failed"
        analysis["title"] = "Could not fetch preview"

    # Verdict
    if not analysis["https"] or analysis["suspicious_keywords"]:
        analysis["verdict"] = "Suspicious ⚠️"
    else:
        analysis["verdict"] = "Likely Safe ✅"

    return analysis


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/scan", methods=["POST"])
def scan():
    image_file = request.files["image"]
    image = Image.open(image_file)

    # OCR
    text = pytesseract.image_to_string(image)

    urls = re.findall(URL_REGEX, text)

    if not urls:
        return jsonify({"error": "No link detected in image"})

    results = []
    for url in urls:
        results.append({
            "url": url,
            "analysis": analyze_url(url)
        })

    return jsonify(results)


if __name__ == "__main__":
    app.run(debug=True)
