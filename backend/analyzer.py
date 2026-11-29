"""URL analysis: ML model (trained on malicious_phish.csv) + heuristics + optional threat intel."""
import os, re, base64
from urllib.parse import urlparse
import requests

try:
    import joblib
except ImportError:
    joblib = None

MODEL_PATH = os.path.join(os.path.dirname(__file__), "model.joblib")
_model = None
SUSPICIOUS_TLDS = {"tk", "ml", "ga", "cf", "gq", "xyz", "top", "click", "work", "zip", "mov", "icu", "buzz", "country", "loan"}
KEYWORDS = ["login", "verify", "secure", "account", "update", "banking", "signin", "confirm", "paypal",
            "password", "wallet", "free", "bonus", "gift", "invoice", "suspend", "unlock", "webscr"]
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly", "cutt.ly"}


def normalize(url: str) -> str:
    url = url.strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = "http://" + url
    return url


def ml_text(url: str) -> str:
    u = re.sub(r"^[a-zA-Z]+://", "", url.strip().lower())
    return re.sub(r"^www\.", "", u)


def load_model():
    global _model
    if _model is None and joblib and os.path.exists(MODEL_PATH):
        _model = joblib.load(MODEL_PATH)
    return _model


def ml_predict(url: str):
    m = load_model()
    if m is None:
        return None
    probs = m.predict_proba([ml_text(url)])[0]
    return {c: float(p) for c, p in zip(m.classes_, probs)}


def heuristics(url: str):
    p = urlparse(url)
    host = (p.hostname or "").lower()
    checks, penalty = [], 0

    def add(name, status, detail, pen=0):
        nonlocal penalty
        checks.append({"name": name, "status": status, "detail": detail})
        penalty += pen

    https = p.scheme == "https"
    add("HTTPS encryption", "pass" if https else "warn",
        "Connection uses HTTPS" if https else "No HTTPS - traffic is not encrypted", 0 if https else 10)
    is_ip = bool(re.fullmatch(r"(\d{1,3}\.){3}\d{1,3}", host))
    add("IP address as host", "fail" if is_ip else "pass",
        "Host is a raw IP address" if is_ip else "Host is a domain name", 25 if is_ip else 0)
    n = len(url)
    add("URL length", "warn" if n > 100 else "pass", f"{n} characters" + (" (unusually long)" if n > 100 else ""),
        8 if n > 100 else 0)
    subs = max(0, host.count(".") - 1)
    add("Subdomain depth", "warn" if subs >= 3 else "pass", f"{subs} subdomain level(s)", 10 if subs >= 3 else 0)
    add("'@' symbol in URL", "fail" if "@" in url else "pass",
        "Can hide the real destination" if "@" in url else "Not present", 20 if "@" in url else 0)
    tld = host.rsplit(".", 1)[-1] if "." in host else ""
    bad = tld in SUSPICIOUS_TLDS
    add("Top-level domain", "warn" if bad else "pass", f".{tld}" + (" is commonly abused" if bad else ""), 12 if bad else 0)
    found = [k for k in KEYWORDS if k in url.lower()]
    add("Sensitive keywords", "warn" if len(found) >= 2 else "pass",
        ", ".join(found) if found else "None found", 12 if len(found) >= 2 else 0)
    puny = "xn--" in host
    add("Punycode / lookalike", "fail" if puny else "pass",
        "Internationalised domain (possible homograph attack)" if puny else "Not detected", 20 if puny else 0)
    short = host in SHORTENERS
    add("URL shortener", "warn" if short else "pass",
        "Destination hidden behind a shortener" if short else "Not a known shortener", 10 if short else 0)
    digits = sum(c.isdigit() for c in host)
    add("Digits in domain", "warn" if digits > 4 else "pass", f"{digits} digit(s)", 6 if digits > 4 else 0)
    hy = host.count("-")
    add("Hyphens in domain", "warn" if hy >= 3 else "pass", f"{hy} hyphen(s)", 6 if hy >= 3 else 0)
    return checks, min(penalty, 100)


def virustotal(url: str):
    key = os.getenv("VIRUSTOTAL_API_KEY")
    if not key:
        return {"enabled": False}
    try:
        uid = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
        r = requests.get(f"https://www.virustotal.com/api/v3/urls/{uid}", headers={"x-apikey": key}, timeout=12)
        if r.status_code == 404:
            requests.post("https://www.virustotal.com/api/v3/urls", headers={"x-apikey": key}, data={"url": url}, timeout=12)
            return {"enabled": True, "status": "submitted for analysis", "malicious": 0, "suspicious": 0, "harmless": 0}
        r.raise_for_status()
        s = r.json()["data"]["attributes"]["last_analysis_stats"]
        return {"enabled": True, "status": "ok", "malicious": s.get("malicious", 0),
                "suspicious": s.get("suspicious", 0), "harmless": s.get("harmless", 0)}
    except Exception as e:
        return {"enabled": True, "status": f"error: {e.__class__.__name__}"}


def safe_browsing(url: str):
    key = os.getenv("GOOGLE_SAFE_BROWSING_KEY")
    if not key:
        return {"enabled": False}
    body = {"client": {"clientId": "urlshield", "clientVersion": "1.0"},
            "threatInfo": {"threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
                           "platformTypes": ["ANY_PLATFORM"], "threatEntryTypes": ["URL"],
                           "threatEntries": [{"url": url}]}}
    try:
        r = requests.post(f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={key}", json=body, timeout=12)
        r.raise_for_status()
        m = r.json().get("matches", [])
        return {"enabled": True, "status": "ok", "flagged": bool(m), "threats": sorted({x["threatType"] for x in m})}
    except Exception as e:
        return {"enabled": True, "status": f"error: {e.__class__.__name__}"}


def scan(raw_url: str) -> dict:
    url = normalize(raw_url)
    checks, penalty = heuristics(url)
    heur_risk = penalty / 100
    probs = ml_predict(url)

    if probs:
        ml_risk = 1 - probs.get("benign", 0)
        category = max(probs, key=probs.get)
        risk = 0.7 * ml_risk + 0.3 * heur_risk
    else:
        category, risk = "unknown", heur_risk

    vt, gsb = virustotal(url), safe_browsing(url)
    if vt.get("malicious", 0) > 0 or vt.get("suspicious", 0) > 2:
        risk = max(risk, 0.85 + min(vt.get("malicious", 0), 10) / 100)
        if category in ("benign", "unknown"):
            category = "malware"
    if gsb.get("flagged"):
        risk = max(risk, 0.95)
        if category in ("benign", "unknown"):
            category = "phishing"

    risk = max(0.0, min(1.0, risk))
    score = round((1 - risk) * 100, 1)
    verdict = "Safe" if score >= 75 else "Suspicious" if score >= 45 else "Dangerous"
    if verdict != "Safe" and category in ("benign", "unknown"):
        category = "suspicious-pattern"
    if verdict == "Safe":
        category = "benign"

    recs = {
        "Safe": ["No significant threat indicators were found.", "Still avoid entering passwords on unfamiliar pages."],
        "Suspicious": ["Do not enter credentials or personal data.", "Verify the domain through an official source.",
                       "Open only in an isolated browser or sandbox if necessary."],
        "Dangerous": ["Do NOT open this link.", "Report it to your IT/security team.",
                      "If already visited, change passwords and run a malware scan."],
    }[verdict]
    p = urlparse(url)
    return {"url": url, "host": p.hostname, "scheme": p.scheme, "verdict": verdict, "category": category,
            "safety_score": score, "risk_percent": round(risk * 100, 1),
            "ml": {"available": probs is not None, "probabilities": probs or {}},
            "heuristic_risk": round(heur_risk * 100, 1), "checks": checks,
            "threat_intel": {"virustotal": vt, "safe_browsing": gsb}, "recommendations": recs}
