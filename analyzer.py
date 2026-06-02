from urllib.parse import urlparse
from datetime import datetime
import re
import uuid

from data.keywords import KEYWORDS
from data.brands import BRANDS
from data.risky_tlds import RISKY_TLDS
from data.shorteners import SHORTENERS
from data.mock_scam_domains import MOCK_SCAM_DOMAINS


def normalize_url(url: str) -> str:
    url = (url or "").strip()
    if not url:
        return ""
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    return url


def get_hostname(url: str) -> str:
    try:
        return (urlparse(url).hostname or "").lower()
    except Exception:
        return ""


def add_signal(signals, key, label, category, severity, weight, reason):
    signals.append({
        "key": key,
        "label": label,
        "category": category,
        "severity": severity,
        "weight": weight,
        "reason": reason
    })


def detect_url_signals(url: str, hostname: str, signals):
    parsed = urlparse(url)

    if parsed.scheme != "https":
        add_signal(
            signals, "missing_https", "Missing HTTPS", "url", "medium", 18,
            "The URL does not use HTTPS, which reduces trust and security."
        )

    if hostname in MOCK_SCAM_DOMAINS:
        add_signal(
            signals, "known_scam_domain", "Known suspicious domain", "domain", "critical", 45,
            "This domain matches a locally flagged suspicious domain."
        )

    if hostname in SHORTENERS:
        add_signal(
            signals, "url_shortener", "URL shortener used", "url", "medium", 12,
            "URL shorteners can hide the real destination."
        )

    if re.match(r"^\d+\.\d+\.\d+\.\d+$", hostname):
        add_signal(
            signals, "ip_host", "IP address used as hostname", "url", "high", 20,
            "Using a raw IP instead of a normal domain can be suspicious."
        )

    if hostname.startswith("xn--"):
        add_signal(
            signals, "punycode", "Punycode hostname", "url", "high", 20,
            "Punycode can be used for lookalike domain attacks."
        )

    tld = hostname.split(".")[-1] if "." in hostname else ""
    if tld in RISKY_TLDS:
        add_signal(
            signals, "risky_tld", "Risky top-level domain", "domain", "medium", 14,
            f"The domain uses .{tld}, which is more commonly abused."
        )

    if hostname.count(".") >= 3:
        add_signal(
            signals, "many_subdomains", "Many subdomains", "url", "medium", 10,
            "Excessive subdomains can be used to imitate trusted brands."
        )

    if len(url) > 120:
        add_signal(
            signals, "long_url", "Very long URL", "url", "low", 6,
            "Long URLs can hide suspicious paths and parameters."
        )

    suspicious_terms = ["login", "verify", "secure", "update", "wallet", "bonus", "claim"]
    found_terms = [term for term in suspicious_terms if term in url.lower()]
    if found_terms:
        add_signal(
            signals, "suspicious_url_terms", "Suspicious URL keywords", "url", "medium", 10,
            f"The URL contains suspicious terms: {', '.join(found_terms)}."
        )


def detect_text_signals(text: str, signals):
    text_lower = (text or "").lower()

    for word in KEYWORDS["urgency"]:
        if word in text_lower:
            add_signal(
                signals, "urgency_language", "Urgency language", "text", "medium", 10,
                f"The content includes urgency wording like '{word}'."
            )
            break

    for word in KEYWORDS["credential"]:
        if word in text_lower:
            add_signal(
                signals, "credential_request", "Credential request language", "text", "high", 20,
                f"The content contains credential-related wording like '{word}'."
            )
            break

    for word in KEYWORDS["payment"]:
        if word in text_lower:
            add_signal(
                signals, "payment_request", "Payment request language", "payment", "high", 22,
                f"The content contains payment-related wording like '{word}'."
            )
            break

    for word in KEYWORDS["crypto"]:
        if word in text_lower:
            add_signal(
                signals, "seed_phrase_request", "Sensitive crypto wallet request", "payment", "critical", 45,
                f"The content contains highly sensitive crypto wording like '{word}'."
            )
            break


def detect_html_signals(html: str, signals):
    html_lower = (html or "").lower()

    if 'type="password"' in html_lower or "type='password'" in html_lower:
        add_signal(
            signals, "password_field", "Password field detected", "form", "high", 20,
            "The pasted HTML includes a password field."
        )

    if "otp" in html_lower or "verification code" in html_lower:
        add_signal(
            signals, "otp_field", "OTP collection pattern", "form", "high", 22,
            "The HTML appears to request OTP or verification code input."
        )

    if "cvv" in html_lower or "card number" in html_lower:
        add_signal(
            signals, "card_collection", "Payment card data request", "form", "high", 24,
            "The HTML appears to request card details."
        )

    if "seed phrase" in html_lower or "private key" in html_lower or "recovery phrase" in html_lower:
        add_signal(
            signals, "seed_form", "Seed phrase collection detected", "form", "critical", 45,
            "The HTML appears to request wallet recovery credentials."
        )


def detect_brand_signals(hostname: str, text: str, signals):
    host = (hostname or "").lower()
    body = (text or "").lower()

    for brand in BRANDS:
        if brand in body and brand not in host:
            add_signal(
                signals, "brand_impersonation", "Possible brand impersonation", "brand", "high", 26,
                f"The content references {brand.title()} but the hostname does not match that brand."
            )


def score_to_level(score: int) -> str:
    if score <= 19:
        return "Low"
    if score <= 39:
        return "Guarded"
    if score <= 64:
        return "Medium"
    if score <= 84:
        return "High"
    return "Critical"


def compute_confidence(signals) -> str:
    if len(signals) >= 4:
        return "High"
    if len(signals) >= 2:
        return "Medium"
    return "Low"


def summary_for_level(level: str):
    if level == "Low":
        return (
            "This input shows low immediate risk based on the detected signals.",
            "Proceed carefully and verify the source if anything still feels unusual."
        )
    if level == "Guarded":
        return (
            "This input shows some suspicious indicators and should be treated cautiously.",
            "Verify the domain and avoid sharing sensitive information unless fully trusted."
        )
    if level == "Medium":
        return (
            "This input contains multiple suspicious characteristics often seen in phishing or scam content.",
            "Avoid entering credentials or payment details until you verify legitimacy."
        )
    if level == "High":
        return (
            "This input appears risky and shows strong phishing, spoofing, or payment fraud indicators.",
            "Do not sign in, send money, or share sensitive details."
        )
    return (
        "This input appears critically risky and may be part of a phishing or scam attempt.",
        "Leave the page or discard the message immediately. Do not interact further."
    )


def group_signals(signals):
    grouped = {
        "url": [],
        "domain": [],
        "text": [],
        "payment": [],
        "form": [],
        "brand": []
    }
    for signal in signals:
        category = signal["category"]
        if category in grouped:
            grouped[category].append(signal)
    return grouped


def analyze_input(url: str, text: str, html: str, note: str = ""):
    url = normalize_url(url)
    hostname = get_hostname(url)
    signals = []

    if url:
        detect_url_signals(url, hostname, signals)

    if text:
        detect_text_signals(text, signals)

    if html:
        detect_html_signals(html, signals)

    combined_text = f"{text}\n{html}"
    if hostname or combined_text:
        detect_brand_signals(hostname, combined_text, signals)

    score = min(sum(signal["weight"] for signal in signals), 100)
    level = score_to_level(score)
    confidence = compute_confidence(signals)
    summary, recommended_action = summary_for_level(level)

    return {
        "id": str(uuid.uuid4()),
        "analyzedAt": datetime.utcnow().isoformat() + "Z",
        "url": url,
        "hostname": hostname,
        "title": hostname or "Manual Scan",
        "note": note or "",
        "riskScore": score,
        "riskLevel": level,
        "confidence": confidence,
        "summary": summary,
        "recommendedAction": recommended_action,
        "signals": signals,
        "groupedFindings": group_signals(signals),
        "domainIntel": {
            "found": bool(hostname),
            "createdAt": None,
            "ageDays": None,
            "registrar": "Mock Registrar" if hostname else None,
            "status": "mocked"
        },
        "trusted": False
    }
