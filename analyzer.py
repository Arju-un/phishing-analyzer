import email
from email import policy
import re
import whois
from bs4 import BeautifulSoup
from rapidfuzz import fuzz
from datetime import datetime

TOP_BRANDS = ["paypal.com", "google.com", "microsoft.com", "apple.com", "amazon.com", "netflix.com", "facebook.com", "bankofamerica.com"]

DISPOSABLE_DOMAINS = [
    "mailinator.com", "guerrillamail.com", "10minutemail.com",
    "tempmail.com", "throwawaymail.com", "yopmail.com",
    "sharklasers.com", "getnada.com"
]

BRAND_KEYWORDS = {
    "metamask": "metamask.io",
    "paypal": "paypal.com",
    "microsoft": "microsoft.com",
    "google": "google.com",
    "apple": "apple.com",
    "amazon": "amazon.com",
    "netflix": "netflix.com",
    "facebook": "facebook.com",
    "bankofamerica": "bankofamerica.com",
}

def parse_email(file_bytes):
    msg = email.message_from_bytes(file_bytes, policy=policy.default)
    headers = {
        "from": str(msg.get("From", "")),
        "reply_to": str(msg.get("Reply-To", "")),
        "auth_results": str(msg.get("Authentication-Results", "")),
    }
    urls = []
    body_text = ""
    if msg.is_multipart():
        for part in msg.walk():
            if part.get_content_type() == "text/html":
                html = part.get_content()
                soup = BeautifulSoup(html, "lxml")
                body_text += soup.get_text()
                for a in soup.find_all("a", href=True):
                    urls.append(a["href"])
    else:
        body_text = msg.get_content()
    return headers, urls, body_text

def check_headers(headers):
    score = 0
    reasons = []
    auth = headers["auth_results"].lower()

    if "spf=fail" in auth:
        score += 15
        reasons.append("⚠️ SPF check failed (sender not authorized).")
    if "dkim=fail" in auth:
        score += 15
        reasons.append("⚠️ DKIM signature invalid.")
    if "dmarc=fail" in auth:
        score += 20
        reasons.append("🚨 DMARC check failed.")

    from_domain_match = re.search(r'@([\w.-]+)', headers["from"])
    reply_domain_match = re.search(r'@([\w.-]+)', headers["reply_to"])
    from_domain = from_domain_match.group(1).lower() if from_domain_match else ""
    reply_domain = reply_domain_match.group(1).lower() if reply_domain_match else ""

    if from_domain and reply_domain and from_domain != reply_domain:
        score += 15
        reasons.append(f"⚠️ From domain ({from_domain}) doesn't match Reply-To ({reply_domain}).")

    if reply_domain in DISPOSABLE_DOMAINS:
        score += 30
        reasons.append(f"🚨 Reply-To uses disposable email domain ({reply_domain}).")

    display_name = headers["from"].split("<")[0].lower()
    for keyword, official_domain in BRAND_KEYWORDS.items():
        if keyword in display_name:
            if official_domain not in from_domain:
                score += 40
                reasons.append(
                    f"🚨 Display name claims to be '{keyword}' "
                    f"but sender domain is '{from_domain}'."
                )
            break

    return score, reasons

def check_urls(urls):
    score = 0
    reasons = []
    unique_urls = list(set(urls))
    for url in unique_urls[:5]:
        domain = url.split("//")[-1].split("/")[0].split("?")[0]
        try:
            w = whois.whois(domain)
            creation_date = w.creation_date
            if type(creation_date) is list:
                creation_date = creation_date[0]
            if creation_date:
                age_days = (datetime.now() - creation_date).days
                if age_days < 30:
                    score += 25
                    reasons.append(f"🚨 Domain `{domain}` is very new ({age_days} days old).")
        except:
            pass
        for brand in TOP_BRANDS:
            if fuzz.ratio(domain, brand) > 80 and domain != brand:
                score += 30
                reasons.append(f"🚨 Possible typosquatting: `{domain}` looks like `{brand}`.")
                break
    return score, reasons

def analyze_email(file_bytes):
    headers, urls, body_text = parse_email(file_bytes)
    total_score = 0
    all_reasons = []
    h_score, h_reasons = check_headers(headers)
    total_score += h_score
    all_reasons.extend(h_reasons)
    u_score, u_reasons = check_urls(urls)
    total_score += u_score
    all_reasons.extend(u_reasons)
    urgency_words = ["urgent", "verify your account", "suspended", "24 hours"]
    for word in urgency_words:
        if word in body_text.lower():
            total_score += 10
            all_reasons.append(f"⚠️ Urgency keyword found: '{word}'")
            break
    total_score = min(total_score, 100)
    if total_score <= 30:
        verdict = "Low Risk"
    elif total_score <= 60:
        verdict = "Medium Risk"
    else:
        verdict = "High Risk"
    if not all_reasons:
        all_reasons.append("✅ No obvious phishing indicators found.")
    return {
        "score": total_score,
        "verdict": verdict,
        "reasons": all_reasons,
        "headers": headers,
        "urls": urls
    }
