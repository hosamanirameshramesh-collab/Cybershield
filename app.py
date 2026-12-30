from datetime import datetime
import ipaddress
import math
import os
import random
import re
import secrets
import socket
from urllib.parse import urlparse

from flask import Flask, jsonify, render_template, request

from database import (
    get_dashboard_stats,
    init_db,
    save_password_audit,
    save_phishing_scan,
    save_quiz_attempt,
    save_scam_check,
)

app = Flask(__name__)
init_db()

SECURITY_TIPS = [
    "Always inspect the exact domain spelling before entering credentials—attackers often swap 'l' for '1' or 'o' for '0'.",
    "No police officer, CBI official, or court conducts an official arrest or demands bail over a video call.",
    "Never share an OTP, UPI PIN, or remote-access code (AnyDesk/TeamViewer) to 'receive' money or verify KYC.",
    "Use a unique passphrase of 14+ characters for banking and primary email accounts.",
    "Check app permissions before installing: a flashlight or calculator app should never need SMS or Contacts access.",
    "Bookmark your bank and government portals instead of clicking links inside SMS or WhatsApp messages.",
]

SUSPICIOUS_TLDS = {
    "xyz", "top", "click", "link", "tk", "ml", "ga", "cf", "gq",
    "work", "buzz", "rest", "zip", "mov", "support", "cam",
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "cutt.ly", "rb.gy", "shorturl.at",
}

LOOKALIKE_PATTERNS = [
    (r"paypa[l1]|payp[a@]l", "PayPal"),
    (r"g[o0]{2}gle|gmai[l1]", "Google"),
    (r"micr[o0]s[o0]ft|wind[o0]ws", "Microsoft"),
    (r"amaz[o0]n|arnazon", "Amazon"),
    (r"app[l1]e|ic[l1]oud", "Apple"),
    (r"(sbi|hdfc|icici|axis|kotak)[-_]?(kyc|verify|secure|update)", "Banking portal"),
    (r"upi[-_]?(claim|reward|verify|refund)", "UPI service"),
]

SENSITIVE_URL_WORDS = re.compile(
    r"(login|verify|secure|account|password|banking|wallet|claim|gift|free|kyc|update|urgent|refund|confirm)",
    re.IGNORECASE,
)

SCAM_MESSAGE_RULES = [
    {
        "pattern": re.compile(r"\b(digital arrest|cbi|ncb|ed|cyber\s*crime|customs|parcel seized|arrest warrant|money laundering|trai)\b", re.I),
        "weight": 30,
        "category": "Digital Arrest / Authority Impersonation",
        "title": "Fake law-enforcement or government authority threat",
        "detail": "Scammers impersonate police, customs, or regulatory agencies to trigger panic.",
    },
    {
        "pattern": re.compile(r"\b(otp|pin|cvv|mpin|password|aadhaar|pan\s*card|bank\s*details|account\s*number)\b", re.I),
        "weight": 25,
        "category": "Credential / Financial Harvesting",
        "title": "Requests sensitive banking or identity data",
        "detail": "Legitimate organizations never ask for OTPs, PINs, or CVV numbers over chat or call.",
    },
    {
        "pattern": re.compile(r"\b(urgent|immediately|within\s*\d+\s*(hour|hr|min)|account\s*(blocked|suspended|frozen)|last\s*warning|legal\s*action)\b", re.I),
        "weight": 20,
        "category": "High-Pressure Urgency",
        "title": "Artificial urgency or threat of account suspension",
        "detail": "Attackers pressure victims to act quickly before verifying with family or official channels.",
    },
    {
        "pattern": re.compile(r"\b(kyc|re-?verify|update\s*pan|electricity\s*bill|disconnected\s*tonight|sim\s*block)\b", re.I),
        "weight": 20,
        "category": "KYC / Utility Disconnection Scam",
        "title": "Common KYC or utility-disconnection pretext",
        "detail": "Verify KYC or billing status only inside the official provider app or website.",
    },
    {
        "pattern": re.compile(r"\b(won|lottery|jackpot|prize|cashback|free\s*gift|reward\s*points|claim\s*now|part[-\s]*time\s*job|earn\s*daily)\b", re.I),
        "weight": 20,
        "category": "Prize / Job Bait Scam",
        "title": "Too-good-to-be-true reward or easy-income lure",
        "detail": "Unsolicited prizes and guaranteed daily-income offers are classic phishing/advance-fee hooks.",
    },
    {
        "pattern": re.compile(r"(https?://\S+|www\.\S+|bit\.ly/\S+|tinyurl\.com/\S+)", re.I),
        "weight": 15,
        "category": "Embedded Link",
        "title": "Contains an external or shortened link",
        "detail": "Avoid tapping links inside unsolicited messages; inspect them or navigate independently.",
    },
    {
        "pattern": re.compile(r"\b(anydesk|teamviewer|quicksupport|rustdesk|screen\s*share|apk)\b", re.I),
        "weight": 25,
        "category": "Remote Access / Malware Risk",
        "title": "Mentions screen-sharing tools or APK files",
        "detail": "Never install APK files from chats or grant remote screen control to unknown callers.",
    },
]

QUIZ_QUESTIONS = [
    {
        "id": "q1",
        "question": "1. What is phishing?",
        "options": [
            ("a", "A type of online fraud that tricks people into revealing sensitive data"),
            ("b", "A computer game"),
            ("c", "A programming language"),
        ],
        "answer": "a",
        "explanation": "Phishing uses deceptive emails, messages, or fake sites to steal credentials, OTPs, or money.",
    },
    {
        "id": "q2",
        "question": "2. Should you ever share your OTP or UPI PIN?",
        "options": [
            ("a", "Yes, if someone claims to be from the bank"),
            ("b", "No, never share it with anyone"),
            ("c", "Only to receive a refund or prize"),
        ],
        "answer": "b",
        "explanation": "OTPs and UPI PINs authorize outgoing actions—you never need to share them to receive money or verify support.",
    },
    {
        "id": "q3",
        "question": "3. What should you do before installing an unfamiliar app?",
        "options": [
            ("a", "Grant every permission it asks for"),
            ("b", "Install APK files sent on WhatsApp"),
            ("c", "Check its official store source, reviews, and requested permissions"),
        ],
        "answer": "c",
        "explanation": "Sideloaded APKs and over-privileged apps are common ways spyware and banking trojans infect devices.",
    },
    {
        "id": "q4",
        "question": "4. What is a 'digital arrest' scam?",
        "options": [
            ("a", "A fake threat of arrest over video call used to extort money"),
            ("b", "An automatic phone security update"),
            ("c", "An online university exam"),
        ],
        "answer": "a",
        "explanation": "Law enforcement agencies do not conduct 'digital arrests' or demand money transfers over video calls.",
    },
    {
        "id": "q5",
        "question": "5. What should you do with an unexpected urgent link?",
        "options": [
            ("a", "Open it immediately and log in"),
            ("b", "Forward it to friends so they can test it"),
            ("c", "Avoid clicking it and verify through the official app or bookmarked site"),
        ],
        "answer": "c",
        "explanation": "Always verify urgent alerts independently using an official app or manually typed website address.",
    },
]

PASSPHRASE_WORDS = [
    "amber", "anchor", "atlas", "aurora", "beacon", "breeze", "canyon", "cipher",
    "cobalt", "comet", "compass", "coral", "crimson", "crystal", "delta", "ember",
    "falcon", "fjord", "forest", "galaxy", "glacier", "granite", "harbor", "horizon",
    "indigo", "island", "jasper", "kernel", "lantern", "meadow", "meteor", "nebula",
    "oasis", "orbit", "pebble", "phoenix", "prism", "quartz", "raven", "river",
    "saffron", "shield", "silver", "solstice", "spark", "summit", "timber", "zephyr",
]


def _is_ip_address(hostname: str) -> bool:
    """Return True if hostname is a literal IPv4 or IPv6 address."""
    try:
        ipaddress.ip_address(hostname.strip("[]"))
        return True
    except ValueError:
        return False


def analyze_url_payload(raw_url: str) -> tuple[dict, int]:
    """Run rule-based educational phishing checks on a URL."""
    value = (raw_url or "").strip()
    if not value:
        return {"error": "Please enter a URL to analyze."}, 400

    # Allow users to paste bare domains like example.com/login by normalizing for parse check
    candidate = value if "://" in value else f"https://{value}"
    had_explicit_scheme = "://" in value

    try:
        parsed = urlparse(candidate)
    except ValueError:
        return {"error": "Invalid URL format. Please check the address and try again."}, 400

    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        return {"error": "Please enter a valid HTTP or HTTPS website URL."}, 400

    hostname = parsed.hostname.lower()
    if not _is_ip_address(hostname) and "." not in hostname:
        return {"error": "Please enter a full domain name (for example, https://example.com)."}, 400

    score = 0
    warnings = []
    passed = []

    # 1. Protocol check
    if had_explicit_scheme and parsed.scheme.lower() == "http":
        score += 15
        warnings.append({
            "title": "Unencrypted HTTP connection",
            "detail": "The URL uses HTTP instead of HTTPS, so traffic is not encrypted in transit.",
            "severity": "medium",
        })
    else:
        passed.append("Uses HTTPS encryption" if had_explicit_scheme else "Evaluated with HTTPS (no scheme supplied)")

    # 2. IP address hostname
    if _is_ip_address(hostname):
        score += 25
        warnings.append({
            "title": "IP address used as hostname",
            "detail": "Legitimate services rarely ask users to log in via a raw IP address.",
            "severity": "high",
        })
    else:
        passed.append("Uses a standard domain name instead of a raw IP address")

    # 3. Embedded credentials / @ symbol
    if parsed.username or parsed.password or "@" in value:
        score += 25
        warnings.append({
            "title": "Embedded '@' or credential prefix",
            "detail": "Attackers use '@' in URLs to disguise the true destination domain.",
            "severity": "high",
        })

    # 4. Punycode / IDN homograph indicator
    labels = [part for part in hostname.split(".") if part]
    if any(part.startswith("xn--") for part in labels):
        score += 20
        warnings.append({
            "title": "Encoded internationalized domain (Punycode)",
            "detail": "The domain contains 'xn--' labels, which can be abused for lookalike characters.",
            "severity": "high",
        })

    # 5. Subdomain depth
    subdomain_count = max(len(labels) - 2, 0)
    if len(labels) > 4:
        score += 15
        warnings.append({
            "title": "Excessive subdomain levels",
            "detail": f"The hostname has {len(labels)} dot-separated parts, often used to mimic trusted brands.",
            "severity": "medium",
        })

    # 6. Long hostname
    if len(hostname) > 40:
        score += 10
        warnings.append({
            "title": "Unusually long domain name",
            "detail": f"Hostname is {len(hostname)} characters long; verify the root domain carefully.",
            "severity": "low",
        })

    # 7. High-risk / frequently abused TLD
    tld = labels[-1] if labels else ""
    if tld in SUSPICIOUS_TLDS:
        score += 15
        warnings.append({
            "title": f"Frequently abused top-level domain (.{tld})",
            "detail": "This TLD is inexpensive and commonly seen in disposable phishing campaigns.",
            "severity": "medium",
        })

    # 8. URL shortener
    if hostname in URL_SHORTENERS:
        score += 15
        warnings.append({
            "title": "URL shortener detected",
            "detail": "Shortened links hide the true destination until clicked.",
            "severity": "medium",
        })

    # 9. Brand lookalike patterns
    for pattern, brand in LOOKALIKE_PATTERNS:
        if re.search(pattern, hostname, re.IGNORECASE):
            score += 20
            warnings.append({
                "title": f"Possible {brand} lookalike or impersonation pattern",
                "detail": f"Hostname matches patterns frequently used to spoof {brand}.",
                "severity": "high",
            })
            break

    # 10. Sensitive or promotional keywords in full URL
    matched_words = sorted({m.group(0).lower() for m in SENSITIVE_URL_WORDS.finditer(value)})
    if matched_words:
        score += 10
        warnings.append({
            "title": "Sensitive or urgency keywords in URL",
            "detail": f"Detected terms: {', '.join(matched_words[:5])}.",
            "severity": "low",
        })

    # 11. Non-standard port
    if parsed.port and parsed.port not in {80, 443}:
        score += 15
        warnings.append({
            "title": f"Non-standard port (:{parsed.port})",
            "detail": "Public websites rarely require custom port numbers for login pages.",
            "severity": "medium",
        })

    # 12. Very long complete URL
    if len(value) > 120:
        score += 10
        warnings.append({
            "title": "Excessively long URL",
            "detail": f"Total URL length is {len(value)} characters, which can obscure deceptive parameters.",
            "severity": "low",
        })

    if not warnings:
        passed.append("No suspicious keywords, punycode, or lookalike patterns detected")

    score = min(score, 100)
    if score >= 40:
        level = "High Risk"
        color = "#ff5268"
        description = "Multiple phishing indicators were detected. Do not enter credentials or download files from this link."
    elif score >= 20:
        level = "Medium Risk"
        color = "#ffb547"
        description = "Some warning patterns were detected. Verify the exact domain through an official bookmark before proceeding."
    else:
        level = "Low Detected Risk"
        color = "#39d99a"
        description = "Few listed warning patterns were found. This is not proof that the site is safe—always verify before signing in."

    save_phishing_scan(score, level)

    return {
        "url": value,
        "score": score,
        "level": level,
        "color": color,
        "description": description,
        "warnings": warnings,
        "passed": passed,
        "url_info": {
            "domain": hostname,
            "protocol": f"{parsed.scheme.upper()}:",
            "https": parsed.scheme.lower() == "https",
            "subdomain_count": subdomain_count,
            "length": len(value),
        },
        "recommendations": [
            "Verify the root domain spelling independently before signing in.",
            "Never enter OTPs, passwords, or banking PINs from an unsolicited link.",
            "Do not download executable or APK files from unverified pages.",
            "Access sensitive portals via saved bookmarks or official mobile apps.",
        ],
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    }, 200


def analyze_message_payload(message: str) -> tuple[dict, int]:
    """Inspect an SMS, WhatsApp, email, or call transcript for scam patterns."""
    text = (message or "").strip()
    if len(text) < 10:
        return {"error": "Please paste at least 10 characters of the message or transcript to analyze."}, 400

    score = 0
    findings = []
    categories = []

    for rule in SCAM_MESSAGE_RULES:
        if rule["pattern"].search(text):
            score += rule["weight"]
            findings.append({
                "title": rule["title"],
                "detail": rule["detail"],
                "category": rule["category"],
            })
            if rule["category"] not in categories:
                categories.append(rule["category"])

    # Excessive exclamation / ALL CAPS shouting heuristic
    caps_words = re.findall(r"\b[A-Z]{4,}\b", text)
    if len(caps_words) >= 3 or text.count("!") >= 3:
        score += 10
        findings.append({
            "title": "Emotional pressure formatting",
            "detail": "Heavy use of ALL CAPS or exclamation marks is often used to manufacture panic.",
            "category": "Psychological Pressure",
        })

    score = min(score, 100)
    if score >= 50:
        verdict = "High Scam Likelihood"
        color = "#ff5268"
        summary = "Strong scam signals detected. Do not reply, click links, install apps, or transfer money."
    elif score >= 25:
        verdict = "Suspicious Message"
        color = "#ffb547"
        summary = "Caution advised. Independently verify this claim through official phone numbers or apps."
    else:
        verdict = "Low Detected Risk"
        color = "#39d99a"
        summary = "No common scam keywords matched, though you should still verify unexpected requests."

    save_scam_check(score, verdict)

    return {
        "score": score,
        "verdict": verdict,
        "color": color,
        "summary": summary,
        "categories": categories or ["General Screening"],
        "findings": findings,
        "next_steps": [
            "Block and report the sender if the request is unsolicited.",
            "Never stay on a video call with strangers claiming to be police or officials.",
            "Call your bank or family directly using a known trusted number.",
            "Report Indian cybercrime incidents at cybercrime.gov.in or helpline 1930.",
        ],
    }, 200


def evaluate_password_payload(password: str) -> tuple[dict, int]:
    """Evaluate password strength using educational entropy and pattern checks."""
    if not password:
        return {"error": "Please enter a password to evaluate."}, 400

    length = len(password)
    has_lower = any(c.islower() for c in password)
    has_upper = any(c.isupper() for c in password)
    has_digit = any(c.isdigit() for c in password)
    has_symbol = any(not c.isalnum() for c in password)

    charset = (
        (26 if has_lower else 0)
        + (26 if has_upper else 0)
        + (10 if has_digit else 0)
        + (32 if has_symbol else 0)
    )
    entropy_bits = round(length * math.log2(max(charset, 1)), 1)

    issues = []
    score = 0

    if length >= 16:
        score += 40
    elif length >= 12:
        score += 30
    elif length >= 8:
        score += 18
    else:
        score += 5
        issues.append("Too short—use at least 12 to 16 characters.")

    variety = sum([has_lower, has_upper, has_digit, has_symbol])
    score += variety * 12

    lower_pw = password.lower()
    common_weak = {"password", "123456", "12345678", "qwerty", "admin", "letmein", "welcome", "india123"}
    if lower_pw in common_weak or re.search(r"(password|qwerty|12345|admin)", lower_pw):
        score = min(score, 20)
        issues.append("Contains an easily guessed common word or keyboard sequence.")

    if re.search(r"(.)\1\1", password):
        score -= 10
        issues.append("Contains repeated identical characters (e.g., 'aaa' or '111').")

    if re.search(r"(19\d\d|20\d\d)", password):
        score -= 5
        issues.append("Contains a year pattern, which attackers check early in dictionaries.")

    score = max(0, min(score, 100))

    if score >= 80:
        strength = "Very Strong"
        color = "#39d99a"
        crack_tier = "Centuries against offline brute-force"
    elif score >= 60:
        strength = "Strong"
        color = "#35aaff"
        crack_tier = "Years to decades"
    elif score >= 35:
        strength = "Moderate"
        color = "#ffb547"
        crack_tier = "Hours to weeks"
    else:
        strength = "Weak"
        color = "#ff5268"
        crack_tier = "Seconds to minutes"

    save_password_audit(score)

    return {
        "score": score,
        "strength": strength,
        "color": color,
        "entropy_bits": entropy_bits,
        "crack_tier": crack_tier,
        "checks": {
            "length_12_plus": length >= 12,
            "lowercase": has_lower,
            "uppercase": has_upper,
            "digits": has_digit,
            "symbols": has_symbol,
        },
        "issues": issues,
    }, 200


def _build_context(page: str, **extra) -> dict:
    """Assemble shared template context for all CyberShield pages."""
    context = {
        "page": page,
        "daily_tip": random.choice(SECURITY_TIPS),
        "stats": get_dashboard_stats(),
        "quiz_questions": QUIZ_QUESTIONS,
    }
    context.update(extra)
    return context


@app.route("/")
def home():
    return render_template("index.html", **_build_context("home"))


@app.route("/phishing")
def phishing():
    return render_template("index.html", **_build_context("phishing"))


@app.route("/scam-detector")
def scam_detector():
    return render_template("index.html", **_build_context("scam"))


@app.route("/password-checker")
def password_checker():
    return render_template("index.html", **_build_context("password"))


@app.route("/digital-arrest")
def digital_arrest():
    return render_template("index.html", **_build_context("digital"))


@app.route("/malicious-apps")
def malicious_apps():
    return render_template("index.html", **_build_context("apps"))


@app.route("/quiz")
def quiz():
    return render_template("index.html", **_build_context("quiz"))


@app.route("/api/analyze-url", methods=["POST"])
def api_analyze_url():
    data = request.get_json(silent=True) or {}
    payload, status = analyze_url_payload(data.get("url", ""))
    return jsonify(payload), status


@app.route("/api/analyze-message", methods=["POST"])
def api_analyze_message():
    data = request.get_json(silent=True) or {}
    payload, status = analyze_message_payload(data.get("message", ""))
    return jsonify(payload), status


@app.route("/api/check-password", methods=["POST"])
def api_check_password():
    data = request.get_json(silent=True) or {}
    payload, status = evaluate_password_payload(data.get("password", ""))
    return jsonify(payload), status


@app.route("/api/generate-passphrase", methods=["GET"])
def api_generate_passphrase():
    words = [secrets.choice(PASSPHRASE_WORDS).capitalize() for _ in range(4)]
    number = secrets.randbelow(90) + 10
    symbol = secrets.choice(["!", "@", "#", "$", "%"])
    passphrase = f"{'-'.join(words)}-{number}{symbol}"
    return jsonify({"passphrase": passphrase})


@app.route("/api/quiz-submit", methods=["POST"])
def api_quiz_submit():
    data = request.get_json(silent=True) or {}
    answers = data.get("answers", {})
    missing = [q["id"] for q in QUIZ_QUESTIONS if q["id"] not in answers]
    if missing:
        return jsonify({
            "error": "Please answer all questions.",
            "unanswered": len(missing),
        }), 400

    score = 0
    feedback = []
    for q in QUIZ_QUESTIONS:
        chosen = answers.get(q["id"])
        is_correct = chosen == q["answer"]
        if is_correct:
            score += 1
        feedback.append({
            "id": q["id"],
            "question": q["question"],
            "correct": is_correct,
            "correct_answer": q["answer"],
            "explanation": q["explanation"],
        })

    save_quiz_attempt(score, len(QUIZ_QUESTIONS))

    return jsonify({
        "score": score,
        "total": len(QUIZ_QUESTIONS),
        "feedback": feedback,
    })


@app.route("/api/stats", methods=["GET"])
def api_stats():
    return jsonify(get_dashboard_stats())


@app.errorhandler(404)
def not_found(error):
    return render_template("index.html", **_build_context("404")), 404


def _get_local_ip() -> str:
    """Return the primary LAN IPv4 address for mobile device testing."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(("8.8.8.8", 80))
            return sock.getsockname()[0]
    except OSError:
        return "127.0.0.1"


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    debug = os.environ.get("FLASK_DEBUG", "true").lower() == "true"
    local_ip = _get_local_ip()
    print("CyberShield running on:")
    print(f"  Local:   http://127.0.0.1:{port}")
    print(f"  Mobile:  http://{local_ip}:{port} (same Wi-Fi network)")
    app.run(host="0.0.0.0", port=port, debug=debug)
