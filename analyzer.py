import ipaddress
import re
import uuid
from datetime import datetime, timezone
from urllib.parse import urlparse

from data.brands import BRANDS
from data.keywords import KEYWORDS
from data.mock_scam_domains import MOCK_SCAM_DOMAINS
from data.risky_tlds import RISKY_TLDS
from data.shorteners import SHORTENERS

MAX_FIELD_CHARS = 200_000

_SCAM = frozenset(MOCK_SCAM_DOMAINS)
_SHORT = frozenset(SHORTENERS)
_RISKY_TLDS = frozenset(RISKY_TLDS)
_SECOND_LEVEL = frozenset({"co", "com", "org", "net", "gov", "edu", "ac"})
_SCHEME_RE = re.compile(r"^[a-z][a-z0-9+.\-]*://", re.I)
_URL_TERMS_RE = re.compile(r"login|verify|secure|update|wallet|bonus|claim")
_LEET = str.maketrans({"1": "l", "0": "o", "3": "e", "5": "s", "@": "a"})
_TOKEN_SPLIT = re.compile(r"[^a-z0-9]+")


def _phrase_re(words):
    return re.compile(r"\b(?:%s)\b" % "|".join(re.escape(w) for w in words), re.I)


_KEYWORD_RES = {name: _phrase_re(words) for name, words in KEYWORDS.items()}
_BRAND_TEXT_RES = {b: _phrase_re(info["terms"]) for b, info in BRANDS.items()}
_BRAND_LABELS = {b: frozenset(info["labels"]) for b, info in BRANDS.items()}

_TAG_BLOCK_RE = re.compile(r"<(script|style)\b.*?</\1\s*>|<!--.*?-->", re.I | re.S)
_TAG_RE = re.compile(r"<[^>]+>")
_PASSWORD_RE = re.compile(r"type\s*=\s*[\"']?\s*password", re.I)
_OTP_RE = re.compile(r"\botp\b|verification[\s_-]*code|one[\s-]*time[\s-]*(?:code|password|pin)", re.I)
_CARD_RE = re.compile(r"\bcvv\b|\bcvc\b|card[\s_-]*number|autocomplete\s*=\s*[\"']?cc-", re.I)
_SEED_RE = re.compile(r"seed[\s_-]*phrase|private[\s_-]*key|recovery[\s_-]*phrase", re.I)
_FORM_ACTION_RE = re.compile(r"<form\b[^>]*\baction\s*=\s*[\"']?\s*(https?://[^\"'\s>]+)", re.I)


def normalize_url(url: str) -> str:
    url = (url or "").strip()
    if not url:
        return ""
    if not _SCHEME_RE.match(url):
        url = "https://" + url
    return url


def parse_url(url: str):
    try:
        parsed = urlparse(url)
        return parsed, (parsed.hostname or "").lower().rstrip(".")
    except ValueError:
        return None, ""


def get_hostname(url: str) -> str:
    return parse_url(url)[1]


def host_in(host: str, domains) -> bool:
    labels = host.split(".")
    return any(".".join(labels[i:]) in domains for i in range(len(labels)))


def registrable(host: str) -> str:
    labels = host.split(".")
    if len(labels) >= 3 and len(labels[-1]) == 2 and labels[-2] in _SECOND_LEVEL:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def normalize_trusted(items) -> frozenset:
    out = set()
    for item in items or []:
        if not isinstance(item, str):
            continue
        d = item.strip().lower()
        if not d:
            continue
        if "://" in d:
            d = get_hostname(d)
        d = d.split("/")[0].lstrip(".")
        if d.startswith("www."):
            d = d[4:]
        if d:
            out.add(d)
    return frozenset(out)


def visible_text(html: str) -> str:
    return _TAG_RE.sub(" ", _TAG_BLOCK_RE.sub(" ", html))


def add_signal(signals, key, label, category, severity, weight, reason):
    signals.append({
        "key": key, "label": label, "category": category,
        "severity": severity, "weight": weight, "reason": reason,
    })


def detect_url_signals(url, parsed, hostname, signals):
    if parsed is None:
        add_signal(signals, "malformed_url", "Malformed URL", "url", "medium", 15,
                   "The URL could not be parsed, which is common in obfuscated links.")
        return

    if parsed.scheme != "https":
        add_signal(signals, "missing_https", "Missing HTTPS", "url", "medium", 18,
                   "The URL does not use HTTPS, which reduces trust and security.")

    if "@" in (parsed.netloc or ""):
        add_signal(signals, "userinfo_in_url", "Credentials-style '@' in URL", "url", "high", 25,
                   "Text before '@' is ignored by browsers; attackers use it to fake a trusted name.")

    if not hostname:
        return

    if host_in(hostname, _SCAM):
        add_signal(signals, "known_scam_domain", "Known suspicious domain", "domain", "critical", 45,
                   "This domain matches a locally flagged suspicious domain.")

    if host_in(hostname, _SHORT):
        add_signal(signals, "url_shortener", "URL shortener used", "url", "medium", 12,
                   "URL shorteners can hide the real destination.")

    is_ip = False
    try:
        ipaddress.ip_address(hostname)
        is_ip = True
    except ValueError:
        pass
    if is_ip:
        add_signal(signals, "ip_host", "IP address used as hostname", "url", "high", 20,
                   "Using a raw IP instead of a normal domain can be suspicious.")
        return

    labels = hostname.split(".")
    if any(l.startswith("xn--") for l in labels):
        add_signal(signals, "punycode", "Punycode hostname", "url", "high", 20,
                   "Punycode can be used for lookalike domain attacks.")

    tld = labels[-1] if len(labels) > 1 else ""
    if tld in _RISKY_TLDS:
        add_signal(signals, "risky_tld", "Risky top-level domain", "domain", "medium", 14,
                   f"The domain uses .{tld}, which is more commonly abused.")

    if len(labels) - len(registrable(hostname).split(".")) >= 3:
        add_signal(signals, "many_subdomains", "Many subdomains", "url", "medium", 10,
                   "Excessive subdomains can be used to imitate trusted brands.")

    if len(url) > 120:
        add_signal(signals, "long_url", "Very long URL", "url", "low", 6,
                   "Long URLs can hide suspicious paths and parameters.")

    found = sorted(set(_URL_TERMS_RE.findall(url.lower().split("://", 1)[-1])))
    if found:
        add_signal(signals, "suspicious_url_terms", "Suspicious URL keywords", "url", "medium", 10,
                   f"The URL contains suspicious terms: {', '.join(found)}.")


def detect_text_signals(text, signals):
    specs = (
        ("urgency", "urgency_language", "Urgency language", "text", "medium", 10,
         "The content includes urgency wording like '{w}'."),
        ("credential", "credential_request", "Credential request language", "text", "high", 20,
         "The content contains credential-related wording like '{w}'."),
        ("payment", "payment_request", "Payment request language", "payment", "high", 22,
         "The content contains payment-related wording like '{w}'."),
        ("crypto", "seed_phrase_request", "Sensitive crypto wallet request", "payment", "critical", 45,
         "The content contains highly sensitive crypto wording like '{w}'."),
    )
    for kw, key, label, cat, sev, weight, reason in specs:
        m = _KEYWORD_RES[kw].search(text)
        if m:
            add_signal(signals, key, label, cat, sev, weight, reason.format(w=m.group(0).lower()))


def detect_html_signals(html, page_host, signals):
    if _PASSWORD_RE.search(html):
        add_signal(signals, "password_field", "Password field detected", "form", "high", 20,
                   "The pasted HTML includes a password field.")
    if _OTP_RE.search(html):
        add_signal(signals, "otp_field", "OTP collection pattern", "form", "high", 22,
                   "The HTML appears to request OTP or verification code input.")
    if _CARD_RE.search(html):
        add_signal(signals, "card_collection", "Payment card data request", "form", "high", 24,
                   "The HTML appears to request card details.")
    if _SEED_RE.search(html):
        add_signal(signals, "seed_form", "Seed phrase collection detected", "form", "critical", 45,
                   "The HTML appears to request wallet recovery credentials.")

    for action in _FORM_ACTION_RE.findall(html):
        target = get_hostname(action)
        if target and target != page_host and not host_in(page_host, {target}):
            add_signal(signals, "external_form_action", "Form submits to another site", "form", "high", 20,
                       f"A form posts data to {target}, not to the page's own host.")
            break


def _official(host: str, brand: str) -> bool:
    return registrable(host).split(".")[0] in _BRAND_LABELS[brand]


def detect_brand_signals(hostname, text, signals, has_other_text_risk):
    lookalikes = []
    if hostname:
        tokens = [t for t in _TOKEN_SPLIT.split(hostname.translate(_LEET)) if t]
        for brand in BRANDS:
            if _official(hostname, brand):
                continue
            if any(t == brand or (len(brand) >= 6 and brand in t) for t in tokens):
                lookalikes.append(brand)
    if lookalikes:
        add_signal(signals, "brand_lookalike_domain", "Brand name used in unofficial domain", "brand", "high", 30,
                   f"The hostname imitates {', '.join(b.title() for b in lookalikes)} but is not an official domain.")

    mentioned = [b for b, rx in _BRAND_TEXT_RES.items() if rx.search(text)]
    if hostname:
        mentioned = [b for b in mentioned if not _official(hostname, b)]
        weight = 26
    else:
        weight = 12 if has_other_text_risk else 0
        if not weight:
            mentioned = []
    if mentioned:
        who = ", ".join(b.title() for b in mentioned)
        reason = (f"The content references {who} but the hostname does not match that brand."
                  if hostname else f"The content references {who} alongside other risky wording, with no URL to verify.")
        add_signal(signals, "brand_impersonation", "Possible brand impersonation", "brand", "high", weight, reason)


def score_to_level(score: int) -> str:
    if score <= 19: return "Low"
    if score <= 39: return "Guarded"
    if score <= 64: return "Medium"
    if score <= 84: return "High"
    return "Critical"


def compute_confidence(signals) -> str:
    if len(signals) >= 4: return "High"
    if len(signals) >= 2: return "Medium"
    return "Low"


_SUMMARIES = {
    "Low": ("This input shows low immediate risk based on the detected signals.",
            "Proceed carefully and verify the source if anything still feels unusual."),
    "Guarded": ("This input shows some suspicious indicators and should be treated cautiously.",
                "Verify the domain and avoid sharing sensitive information unless fully trusted."),
    "Medium": ("This input contains multiple suspicious characteristics often seen in phishing or scam content.",
               "Avoid entering credentials or payment details until you verify legitimacy."),
    "High": ("This input appears risky and shows strong phishing, spoofing, or payment fraud indicators.",
             "Do not sign in, send money, or share sensitive details."),
    "Critical": ("This input appears critically risky and may be part of a phishing or scam attempt.",
                 "Leave the page or discard the message immediately. Do not interact further."),
}


def summary_for_level(level: str):
    return _SUMMARIES.get(level, _SUMMARIES["Critical"])


def group_signals(signals):
    grouped = {k: [] for k in ("url", "domain", "text", "payment", "form", "brand")}
    for s in signals:
        grouped.get(s["category"], []).append(s)
    return grouped


def analyze_input(url: str, text: str, html: str, note: str = "", trusted=None):
    text = (text or "")[:MAX_FIELD_CHARS]
    html = (html or "")[:MAX_FIELD_CHARS]
    note = (note or "")[:1000]

    url = normalize_url(url)
    parsed, hostname = parse_url(url) if url else (None, "")
    is_trusted = bool(hostname) and host_in(hostname, normalize_trusted(trusted)) and not host_in(hostname, _SCAM)

    signals = []
    if url and not is_trusted:
        detect_url_signals(url, parsed, hostname, signals)

    body = f"{text}\n{visible_text(html)}" if html else text
    n_before = len(signals)
    if body.strip():
        detect_text_signals(body, signals)
    if html:
        detect_html_signals(html, hostname, signals)
    has_text_risk = len(signals) > n_before

    if not is_trusted and (hostname or body.strip()):
        detect_brand_signals(hostname, body, signals, has_text_risk)

    score = min(sum(s["weight"] for s in signals), 100)
    level = score_to_level(score)
    summary, action = summary_for_level(level)

    return {
        "id": str(uuid.uuid4()),
        "analyzedAt": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "url": url,
        "hostname": hostname,
        "title": hostname or "Manual Scan",
        "note": note,
        "riskScore": score,
        "riskLevel": level,
        "confidence": compute_confidence(signals),
        "summary": summary,
        "recommendedAction": action,
        "signals": signals,
        "groupedFindings": group_signals(signals),
        "domainIntel": {
            "found": bool(hostname),
            "createdAt": None,
            "ageDays": None,
            "registrar": "Mock Registrar" if hostname else None,
            "status": "mocked",
        },
        "trusted": is_trusted,
    }
