from digital_arrest import scam_warning_signs

from flask import Flask, render_template, request, jsonify
from urllib.parse import urlparse
import re

app = Flask(__name__)


def analyze_url(value):
    value = value.strip()
    reasons = []
    score = 0

    if not value:
        return {
            "score": 0,
            "status": "No URL entered",
            "reasons": ["Please enter a URL."]
        }

    if not re.match(r"^https?://", value, re.I):
        value = "https://" + value

    try:
        parsed = urlparse(value)
        host = parsed.hostname or ""

        if not host or "." not in host:
            reasons.append("Invalid or unusual domain format.")
            score += 40

        if parsed.scheme != "https":
            reasons.append("The URL does not use HTTPS.")
            score += 15

        if re.search(r"\d+\.\d+\.\d+\.\d+", host):
            reasons.append("The URL uses an IP address instead of a typical domain.")
            score += 25

        if "@" in parsed.netloc:
            reasons.append("The URL contains an @ symbol in its address.")
            score += 25

        if len(value) > 100:
            reasons.append("The URL is unusually long.")
            score += 10

        if host.count("-") >= 3:
            reasons.append("The domain contains several hyphens.")
            score += 10

        if host.startswith("xn--") or ".xn--" in host:
            reasons.append("The domain uses internationalized encoding.")
            score += 20

        suspicious_words = [
            "login", "verify", "password", "claim",
            "free", "prize", "wallet", "urgent",
            "banking", "update"
        ]

        found = [
            word for word in suspicious_words
            if word in value.lower()
        ]

        if found:
            reasons.append(
                "Potentially sensitive or misleading words: "
                + ", ".join(found)
            )
            score += min(20, len(found) * 5)

    except Exception:
        reasons.append("Unable to analyze this URL.")
        score = 50

    score = min(score, 100)

    return make_result(score, reasons)


def analyze_message(message):
    reasons = []
    score = 0
    text = message.lower()

    patterns = {
        r"\botp\b": ("Requests or mentions an OTP.", 25),
        r"\bpassword\b": ("Requests password information.", 20),
        r"\bwon\b|\bprize\b|\blottery\b": (
            "Contains a possible prize or lottery claim.", 15
        ),
        r"\burgent\b|\bimmediately\b|\bact now\b": (
            "Uses urgency or pressure tactics.", 15
        ),
        r"\bclick here\b|\bverify now\b": (
            "Encourages clicking or immediate verification.", 15
        ),
        r"\bbank account\b|\bupi\b": (
            "Mentions sensitive banking or payment information.", 10
        ),
        r"\bremote access\b|\bscreen sharing\b": (
            "Mentions remote access or screen sharing.", 20
        ),
        r"\bpolice\b|\barrest\b|\bcourt\b": (
            "Uses possible legal threats or intimidation.", 15
        ),
    }

    for pattern, (reason, points) in patterns.items():
        if re.search(pattern, text):
            reasons.append(reason)
            score += points

    if re.search(r"https?://|www\.", text):
        reasons.append("Contains a web link. Check it before opening.")
        score += 10

    score = min(score, 100)
    return make_result(score, reasons)


def make_result(score, reasons):
    if score >= 60:
        status = "High Risk"
    elif score >= 30:
        status = "Suspicious"
    else:
        status = "Low Risk Indicators"

    if not reasons:
        reasons = ["No configured warning patterns were detected."]

    return {
        "score": score,
        "status": status,
        "reasons": reasons,
        "recommendation": (
            "Do not click links or share sensitive information. "
            "Verify through an official channel."
            if score >= 60 else
            "Be careful. Independently verify the sender and website."
            if score >= 30 else
            "No warning patterns were detected. This does not prove "
            "the content is safe. Verify independently."
        )
    }


@app.route("/")
def home():
    return render_template("index.html")


@app.route("/analyze", methods=["POST"])
def analyze():
    data = request.get_json(silent=True) or {}

    scan_type = data.get("type", "")
    content = data.get("content", "").strip()

    if not content:
        return jsonify({"error": "Please enter something to analyze."}), 400

    if len(content) > 5000:
        return jsonify({"error": "Input is too long. Maximum 5000 characters."}), 400

    if scan_type == "url":
        result = analyze_url(content)
    elif scan_type == "message":
        result = analyze_message(content)
    else:
        return jsonify({"error": "Invalid analysis type."}), 400

    return jsonify(result)

@app.route("/malicious-app")
def malicious_app():
    return render_template("malicious_app.html")


if __name__ == "__main__":
    print(app.url_map)
    app.run(debug=True)
