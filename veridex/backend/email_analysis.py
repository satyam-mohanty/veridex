import pickle
import re
import threading
from email.utils import parseaddr
from pathlib import Path
from urllib.parse import urlsplit

import tldextract

_extract = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)
_lock = threading.Lock()
_models = None
BRANDS = {
    "zomato.com": "Zomato", "swiggy.com": "Swiggy", "swiggy.in": "Swiggy",
    "hdfc.bank.in": "HDFC Bank", "hdfcbank.com": "HDFC Bank",
    "icici.bank.in": "ICICI Bank", "icicibank.com": "ICICI Bank",
    "sbi.bank.in": "State Bank of India", "sbi.co.in": "State Bank of India",
}
BANKS = {domain for domain, name in BRANDS.items() if "Bank" in name}


def root_domain(value):
    host = (urlsplit(value if "://" in value else "https://" + value).hostname or "").lower().rstrip(".")
    parsed = _extract(host)
    return parsed.top_domain_under_public_suffix or host


def known_domain(host):
    host = host.lower().rstrip(".")
    return next((domain for domain in BRANDS if host == domain or host.endswith("." + domain)), "")


def purpose_hint(text):
    if re.search(r"\b(bank statement|account statement|credited|debited|available balance|credit card statement|account balance|bank transfer)\b", text, re.I):
        return "banking"
    if re.search(r"\b(order confirmation|order confirmed|your order|payment received|payment successful|receipt|invoice|tracking number|has shipped|booking confirmation)\b", text, re.I):
        return "transactional"
    if re.search(r"\b(unsubscribe|special offer|discount|shop now|sale|coupon|save \d+|% off|limited.time offer)\b", text, re.I):
        return "promotional"
    return None


def models():
    global _models
    with _lock:
        if _models is None:
            with (Path(__file__).resolve().parents[1] / "models/email_real.pkl").open("rb") as source:
                _models = pickle.load(source)
    return _models


def analyze_email(text, sender="", subject="", links=None):
    text = (subject + "\n" + text)[:20000]
    learned = models()
    spam = float(learned["spam"].predict_proba([text])[0][list(learned["spam"].classes_).index("spam")])
    probabilities = learned["purpose"].predict_proba([text])[0]
    index = int(probabilities.argmax())
    hint = purpose_hint(text)
    category = hint or (str(learned["purpose"].classes_[index]) if probabilities[index] >= .65 else "general")
    address = parseaddr(sender)[1]
    sender_host = address.rsplit("@", 1)[-1].lower() if "@" in address else ""
    recognized = known_domain(sender_host)
    if recognized in BANKS and category == "general":
        category = "banking"
    reasons = [{"promotional": "Offers, discounts or marketing content.", "transactional": "An order, receipt or payment update.", "banking": "An account or banking update.", "general": "An ordinary message or notification."}[category]]
    findings = []
    cleaned = re.sub(r"\b(?:never|do not|don't|will never|won't)\s+(?:ask you to\s+)?(?:share|send|provide|enter)\b[^.!?]*", "", text, flags=re.I)
    if re.search(r"\b(?:send|share|reply with|provide|confirm)\b.{0,45}\b(?:password|otp|pin|cvv|one.time (?:code|password))\b", cleaned, re.I | re.S):
        findings.append("The message asks you to share a password, payment code or other secret.")
    credential_lure = bool(re.search(r"\b(?:account|access)\b.{0,60}\b(?:suspended|blocked|closed|disabled)\b", cleaned, re.I | re.S) and re.search(r"\b(?:verify|sign in|log in|login)\b", cleaned, re.I))
    candidates = list(links or []) + re.findall(r"https?://[^\s<>\"']+", text)
    from url_features import extract_url_features, compute_url_risk_score
    for value in list(dict.fromkeys(candidates))[:20]:
        try:
            parsed = urlsplit(value)
            if parsed.scheme not in {"http", "https"}:
                continue
            host = (parsed.hostname or "").lower()
            if credential_lure and not known_domain(host):
                findings.append("The message threatens to block your account and directs you to an unrecognized sign-in address.")
            if parsed.username or parsed.password:
                findings.append("A link disguises its destination using an address with an @ sign.")
            elif not known_domain(host) and compute_url_risk_score(extract_url_features(value)) >= 70:
                findings.append("A link has several warning signs in its address.")
            if recognized and recognized.split(".")[0] in host and not known_domain(host):
                findings.append("A link uses a lookalike address rather than the sender's recognized domain.")
        except (ValueError, UnicodeError):
            continue
    if recognized:
        reasons.append(f"Sender address uses a recognized {BRANDS[recognized]} domain. Email authentication has not been verified.")
    if findings:
        level, score, label, confidence = "HIGH", 85, "phishing", .85
        reasons = list(dict.fromkeys(findings)) + reasons
    elif category in {"promotional", "transactional", "banking"}:
        level, score, label, confidence = "LOW", 15, "legitimate", round(1 - spam, 4)
    elif spam >= .85:
        level, score, label, confidence = "MEDIUM", 55, "spam", spam
        category = "spam"
        reasons = ["This looks like unwanted mail. It is not confirmed to be a scam."]
    else:
        level, score, label, confidence = "LOW", 20, "legitimate", 1 - spam
    return {"input_type": "email", "label": label, "confidence": confidence,
            "risk_level": level, "risk_score": score, "reasons": reasons,
            "category": category, "category_confidence": None if hint else float(probabilities[index]),
            "sender_domain": sender_host or None, "sender_recognized": bool(recognized),
            "sender_authenticated": False, "explanation": None, "top_keywords": []}
