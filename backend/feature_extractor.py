"""
Multi-Dimensional Syntactic, Structural, and Lexical Feature Extraction Module.
Constructs dense feature vectors across structural authentication, URL heuristics,
psychological pretexting, and adversarial evasion indicators.
"""

import math
import re
from typing import Dict, Any, List, Tuple
from urllib.parse import urlparse
from Levenshtein import distance as lev_distance

# Top authoritative target brands frequently impersonated
TARGET_BRANDS = [
    "google", "microsoft", "apple", "paypal", "amazon", "netflix",
    "chase", "bankofamerica", "wellsfargo", "facebook", "instagram",
    "linkedin", "dropbox", "docusign", "irs", "usps", "fedex", "dhl",
    "cnn", "bbc", "yahoo", "ebay", "walmart", "twitter",
    "bdo", "bpi", "gcash", "maya", "stripe", "github", "uber"
]

# Official registrable roots for protected brands (used to detect brand-in-URL spoofing)
BRAND_OFFICIAL_ROOTS = {
    "google": {"google.com", "gmail.com", "googlemail.com", "gstatic.com", "googleusercontent.com", "youtube.com"},
    "microsoft": {"microsoft.com", "live.com", "office.com", "office365.com", "outlook.com", "microsoftonline.com"},
    "apple": {"apple.com", "icloud.com"},
    "paypal": {"paypal.com", "paypalobjects.com"},
    "amazon": {"amazon.com", "amazon.co.uk", "amazon.de", "amazonaws.com", "a.co"},
    "netflix": {"netflix.com"},
    "chase": {"chase.com", "jpmorganchase.com"},
    "bankofamerica": {"bankofamerica.com", "bofa.com"},
    "wellsfargo": {"wellsfargo.com"},
    "facebook": {"facebook.com", "fb.com", "facebookmail.com", "meta.com"},
    "instagram": {"instagram.com", "meta.com"},
    "linkedin": {"linkedin.com", "licdn.com"},
    "dropbox": {"dropbox.com"},
    "docusign": {"docusign.com", "docusign.net"},
    "irs": {"irs.gov"},
    "usps": {"usps.com"},
    "fedex": {"fedex.com"},
    "dhl": {"dhl.com"},
    "cnn": {"cnn.com"},
    "bbc": {"bbc.co.uk", "bbc.com"},
    "yahoo": {"yahoo.com"},
    "ebay": {"ebay.com"},
    "walmart": {"walmart.com"},
    "twitter": {"twitter.com", "x.com"},
    "bdo": {"bdo.com.ph"},
    "bpi": {"bpi.com.ph"},
    "gcash": {"gcash.com"},
    "maya": {"maya.ph", "paymaya.com"},
    "stripe": {"stripe.com"},
    "github": {"github.com"},
    "uber": {"uber.com"},
}

# Legitimate platforms whose notifications legitimately mention other company names (e.g. LinkedIn job alerts)
TRUSTED_PLATFORM_ROOTS = {
    "linkedin.com", "github.com", "google.com", "youtube.com", "glassdoor.com",
    "indeed.com", "substack.com", "medium.com", "reddit.com", "x.com", "twitter.com",
    "facebookmail.com", "facebook.com", "shein.com", "sheinnotice.com", "shopee.ph",
    "lazada.com.ph", "uber.com", "grab.com", "stripe.com", "amazon.com", "apple.com",
    "microsoft.com", "paypal.com", "bdo.com.ph", "bpi.com.ph", "gcash.com", "maya.ph"
}

# Phishing lure URL tokens on non-first-party domains
PHISH_URL_TOKENS = (
    "login", "signin", "sign-in", "verify", "verification", "password", "passwd",
    "reset", "confirm", "secure", "account", "banking", "wallet", "auth",
    "webmail", "update-billing", "invoice", "restore", "unlock", "suspend"
)

SUSPICIOUS_TLDS = {
    "xyz", "top", "tk", "ml", "ga", "cf", "gq", "icu", "work", "loan",
    "click", "fit", "rest", "buzz", "cam", "shop", "club", "vip", "support",
    "ru", "cc", "cn"
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "buff.ly",
    "is.gd", "cutt.ly", "shorturl.at"
}

# Common benign social, app-store, CDN, and email-service domains found in legitimate HTML emails
BENIGN_THIRD_PARTY_ROOTS = {
    "google.com", "googleusercontent.com", "gstatic.com", "apple.com", "icloud.com",
    "facebook.com", "fb.com", "instagram.com", "twitter.com", "x.com", "linkedin.com",
    "youtube.com", "youtu.be", "tiktok.com", "pinterest.com", "reddit.com", "github.com",
    "sendgrid.net", "mailchimp.com", "list-manage.com", "mandrillapp.com", "hubspotemail.net",
    "hubspotlinks.com", "amazonaws.com", "cloudfront.net", "w3.org", "schema.org"
}

URGENCY_KEYWORDS = [
    "urgent", "immediately", "immediate", "suspended", "suspension",
    "action required", "within 24 hours", "deactivated", "unauthorized",
    "security alert", "compromised", "locked", "expire", "expiring",
    "threat", "terminate", "restricted"
]

FINANCIAL_KEYWORDS = [
    "invoice", "wire", "payment", "billing", "bank", "credit card",
    "overdue", "remittance", "tax", "refund", "receipt", "purchase order",
    "crypto", "bitcoin", "ethereum", "wallet", "funds"
]

CTA_KEYWORDS = [
    "click here", "verify now", "log in", "login", "confirm password",
    "update account", "validate", "reactivate", "view document",
    "download attachment", "sign in"
]

IP_URL_REGEX = re.compile(r'https?://(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?(?:/.*)?')


def calculate_shannon_entropy(string: str) -> float:
    """Computes Shannon entropy H(S) = -sum(p * log2(p))."""
    if not string:
        return 0.0
    prob_dict = {}
    for char in string:
        prob_dict[char] = prob_dict.get(char, 0) + 1
    entropy = 0.0
    length = len(string)
    for count in prob_dict.values():
        p = count / length
        entropy -= p * math.log2(p)
    return float(entropy)


def extract_domain(url_or_email: str) -> str:
    """Extracts lowercase normalized domain from a URL or email address."""
    if not url_or_email:
        return ""
    if "@" in url_or_email and not url_or_email.startswith("http"):
        domain = url_or_email.split("@")[-1].strip().lower()
        domain = re.sub(r'[>\s"\'\)]', '', domain)
        return domain
    # Only treat as a domain/URL if it contains a valid dot '.'
    if "." in url_or_email:
        try:
            target = url_or_email
            if not target.startswith(("http://", "https://")):
                target = "http://" + target
            parsed = urlparse(target)
            netloc = (parsed.netloc or "").split(":")[0].strip().lower()
            if "." in netloc:
                return netloc
        except Exception:
            return ""
    return ""


def get_root_domain(domain: str) -> str:
    """Extracts registrable root domain (e.g. click.email.amazon.com -> amazon.com, online.bdo.com.ph -> bdo.com.ph)."""
    if not domain or "." not in domain:
        return domain
    parts = [p for p in domain.lower().split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    two_part_tlds = {
        "co.uk", "org.uk", "ac.uk", "com.au", "com.ph", "org.ph", "edu.ph", "gov.ph",
        "co.jp", "co.in", "com.br", "com.sg", "com.my", "com.hk", "co.nz", "com.mx"
    }
    last_two = ".".join(parts[-2:])
    if last_two in two_part_tlds and len(parts) >= 3:
        return ".".join(parts[-3:])
    return last_two


def min_brand_levenshtein(domain: str) -> Tuple[int, str]:
    """Calculates the minimum Levenshtein distance to any protected brand name using the registrable root label."""
    if not domain:
        return 99, "none"
    
    # Extract registrable root label so .com.ph / .co.uk does not compare "com"/"co" against 3-letter brands like "cnn"
    root = get_root_domain(domain)
    base = root.split(".")[0] if root else ""
    if not base:
        return 99, "none"
    
    min_dist = 99
    closest_brand = "none"
    for brand in TARGET_BRANDS:
        if base == brand:
            return 0, brand
        # Avoid false typosquat matches on very short domains (e.g. "bdo", "bpi", "abc", "cdn" vs "bbc"/"cnn"/"irs")
        if len(base) < 4 or len(brand) < 4:
            continue
        if abs(len(base) - len(brand)) > 1:
            continue
        dist = lev_distance(base, brand)
        max_allowed = 1 if len(brand) <= 5 else 2
        if dist <= max_allowed and dist < min_dist:
            min_dist = dist
            closest_brand = brand
            
    return min_dist, closest_brand


def extract_features(
    email: Dict[str, Any],
    evasion_telemetry: Dict[str, int]
) -> Tuple[Dict[str, float], List[str]]:
    """
    Transforms sanitized email payload into a continuous feature vector x in R^D.
    Returns (feature_dict, feature_names).
    """
    subject = email.get("subject", "")
    body = email.get("body", "")
    sender = email.get("sender", "")
    reply_to = email.get("reply_to", "")
    display_name = email.get("display_name", "")
    urls = email.get("urls", []) or []
    html_content = email.get("html", "")
    
    sender_domain = extract_domain(sender)
    sender_root = get_root_domain(sender_domain)
    reply_to_domain = extract_domain(reply_to) if reply_to else sender_domain
    
    full_text = f"{subject} {body}".lower()
    # Floor denominator at 50 words so short inbox prescan snippets match full-body density scaling
    token_count = max(50, len(full_text.split()))
    
    # 1. Structural Authentication & Origin Traits
    sender_tld = sender_domain.split(".")[-1] if "." in sender_domain else ""
    suspicious_sender_tld = 1.0 if sender_tld in SUSPICIOUS_TLDS else 0.0
    reply_to_mismatch = 1.0 if (reply_to and reply_to_domain != sender_domain) else 0.0
    
    # Check display name & subject spoofing (e.g. claims "Google", "PayPal", "Bank", but sender is not authentic)
    display_name_lower = display_name.lower()
    subject_lower = subject.lower()
    is_trusted_platform_sender = sender_root in TRUSTED_PLATFORM_ROOTS
    display_brand_spoof = 0.0
    for brand in TARGET_BRANDS:
        brand_pat = rf'\b{re.escape(brand)}\b'
        in_display = bool(re.search(brand_pat, display_name_lower))
        in_subject = (
            not is_trusted_platform_sender
            and bool(re.search(brand_pat, subject_lower))
            and "all-hands" not in subject_lower
            and "meeting" not in subject_lower
        )
        if in_display or in_subject:
            official_roots = BRAND_OFFICIAL_ROOTS.get(brand, set())
            if official_roots:
                matches_official = bool(sender_root) and (sender_root in official_roots)
            else:
                matches_official = bool(sender_domain) and (sender_domain == f"{brand}.com" or sender_domain.endswith(f".{brand}.com"))
            if not sender_domain or not matches_official:
                display_brand_spoof = 1.0
                break

    # Also detect explicit domain claims in subject or display name (e.g. "CNN.com", "PayPal.com")
    if display_brand_spoof == 0.0:
        dom_claim = re.search(r'\b([a-zA-Z0-9-]{3,}\.(?:com|org|net|gov|edu|co|io|cc))\b', f"{display_name_lower} {subject_lower}")
        if dom_claim:
            claimed_dom = dom_claim.group(1).lower()
            if sender_domain and claimed_dom != sender_domain and not sender_domain.endswith("." + claimed_dom):
                display_brand_spoof = 1.0
            
    sender_brand_dist, _ = min_brand_levenshtein(sender_domain)
    # Typosquatting: distance 1 or 2 from known brand, but not exact match
    sender_typosquat = 1.0 if (1 <= sender_brand_dist <= 2) else 0.0
    sender_looks_clean = bool(sender_root) and display_brand_spoof == 0.0 and sender_typosquat == 0.0 and suspicious_sender_tld == 0.0
    
    # 2. URL Structural and Lexical Traits
    # Auto-extract URLs if structured urls array was empty (common in pre-open inbox scans)
    if not urls:
        found_urls = re.findall(r'https?://[^\s<>"]+|www\.[^\s<>"]+|[a-zA-Z0-9-]+\.(?:xyz|top|ru|tk|ml|ga|cf|gq|icu|work|loan|click|support)[^\s<>"]*', full_text)
        if found_urls:
            urls = [{"href": (u if u.startswith("http") else "http://" + u)} for u in found_urls]

    num_ip_urls = 0.0
    num_shortened_urls = 0.0
    max_url_entropy = 0.0
    max_subdomain_depth = 0.0
    url_typosquat = 0.0
    counted_domains = set()
    
    for u in urls:
        raw_u = u.get("href", "") if isinstance(u, dict) else str(u)
        u_domain = extract_domain(raw_u)
        u_root = get_root_domain(u_domain)
        u_tld = u_domain.split(".")[-1] if "." in u_domain else ""

        is_ip = bool(IP_URL_REGEX.match(raw_u))
        is_shortener = any(u_domain == shortener or u_domain.endswith("." + shortener) for shortener in URL_SHORTENERS)
        u_dist, _ = min_brand_levenshtein(u_domain)
        # Detect protected brand embedded inside an unofficial URL hostname (e.g. login-microsoft-auth-portal.net)
        is_brand_url_spoof = False
        if u_domain and u_root not in BENIGN_THIRD_PARTY_ROOTS:
            for brand, official_roots in BRAND_OFFICIAL_ROOTS.items():
                if u_root in official_roots:
                    continue
                if len(brand) >= 4 and brand in u_domain:
                    is_brand_url_spoof = True
                    break
                if len(brand) < 4 and re.search(rf'(?:^|[.-]){re.escape(brand)}(?:[.-]|$)', u_domain):
                    is_brand_url_spoof = True
                    break
        is_typo = (1 <= u_dist <= 2) or is_brand_url_spoof or any(h in u_domain for h in ["spaces.live.com", "narod.ru", "blogspot.com"])

        anchor_mismatch = False
        if isinstance(u, dict):
            anchor = u.get("text", "").strip()
            if "http" in anchor or ".com" in anchor or ".org" in anchor:
                anchor_dom = extract_domain(anchor)
                if anchor_dom and u_domain and get_root_domain(anchor_dom) != u_root:
                    anchor_mismatch = True

        if is_ip:
            num_ip_urls += 1.0
        if is_shortener:
            num_shortened_urls += 1.0
        if is_typo or anchor_mismatch:
            url_typosquat = 1.0

        # Detect third-party HTTPS credential/phishing-lure URLs (e.g. https://webmail-reset-portal.net/login)
        is_third_party_lure_url = (
            bool(u_root)
            and u_root != sender_root
            and u_root not in BENIGN_THIRD_PARTY_ROOTS
            and u_root not in TRUSTED_PLATFORM_ROOTS
            and any(tok in raw_u.lower() for tok in PHISH_URL_TOKENS)
        )

        is_suspicious_url = (
            is_ip or is_shortener or is_typo or anchor_mismatch
            or (u_tld in SUSPICIOUS_TLDS) or ("@" in raw_u) or is_third_party_lure_url
        )

        # Standard HTTPS links from a clean sender with zero suspicious URL signals (first-party, ESP trackers,
        # social/billing links like Braze/Stripe/Zendesk) should not inflate num_urls / entropy / subdomain depth
        # and flip a SAFE inbox prescan into a PHISHING post-scan when opened.
        is_clean_https = sender_looks_clean and raw_u.lower().startswith("https://") and not is_suspicious_url
        is_clean_first_party = sender_looks_clean and bool(u_root) and (u_root == sender_root) and not is_suspicious_url
        is_clean_common_third_party = sender_looks_clean and (u_root in BENIGN_THIRD_PARTY_ROOTS) and not is_suspicious_url
        if is_clean_https or is_clean_first_party or is_clean_common_third_party:
            continue

        counted_domains.add(u_domain or raw_u)

        # Measure entropy on netloc + path (ignore benign marketing query tokens unless URL is already suspicious)
        entropy_target = raw_u
        if not is_suspicious_url:
            try:
                parsed_u = urlparse(raw_u if raw_u.startswith(("http://", "https://")) else "http://" + raw_u)
                entropy_target = f"{parsed_u.netloc}{parsed_u.path}"
            except Exception:
                entropy_target = raw_u

        entropy = calculate_shannon_entropy(entropy_target)
        if entropy > max_url_entropy:
            max_url_entropy = entropy

        subdomain_depth = max(0, len(u_domain.split(".")) - 2)
        if subdomain_depth > max_subdomain_depth:
            max_subdomain_depth = float(subdomain_depth)

    # Count distinct non-benign hostnames (capped at 6) so multi-link newsletters don't overwhelm the linear classifier
    num_urls = float(min(len(counted_domains), 6))
                    
    # 3. Linguistic Urgency & Pretexting Densities
    urgency_hits = sum(full_text.count(kw) for kw in URGENCY_KEYWORDS)
    urgency_density = float(urgency_hits) / token_count * 100.0
    
    financial_hits = sum(full_text.count(kw) for kw in FINANCIAL_KEYWORDS)
    financial_density = float(financial_hits) / token_count * 100.0
    
    cta_hits = sum(full_text.count(kw) for kw in CTA_KEYWORDS)
    cta_density = float(cta_hits) / token_count * 100.0
    
    # Uppercase ratio
    raw_subject_body = f"{subject} {body}"
    alpha_chars = [c for c in raw_subject_body if c.isalpha()]
    total_alpha = max(1, len(alpha_chars))
    uppercase_ratio = sum(1 for c in alpha_chars if c.isupper()) / total_alpha
    
    # 4. Evasion Indicators (capped to training scale so outliers don't explode linear logits)
    zero_width_count = float(min(evasion_telemetry.get("zero_width_characters_detected", 0), 6))
    homoglyphs_count = float(min(evasion_telemetry.get("homoglyphs_detected", 0), 6))
    
    # Hidden elements in HTML
    hidden_elements = 0.0
    if html_content:
        hidden_elements += float(len(re.findall(r'display\s*:\s*none', html_content, re.I)))
        hidden_elements += float(len(re.findall(r'visibility\s*:\s*hidden', html_content, re.I)))
        hidden_elements += float(len(re.findall(r'font-size\s*:\s*0', html_content, re.I)))

    features = {
        "display_brand_spoof": display_brand_spoof,
        "reply_to_mismatch": reply_to_mismatch,
        "suspicious_sender_tld": suspicious_sender_tld,
        "sender_typosquat": sender_typosquat,
        "num_urls": num_urls,
        "num_ip_urls": num_ip_urls,
        "num_shortened_urls": num_shortened_urls,
        "url_typosquat": url_typosquat,
        "max_url_entropy": max_url_entropy,
        "max_subdomain_depth": max_subdomain_depth,
        "urgency_density": urgency_density,
        "financial_density": financial_density,
        "cta_density": cta_density,
        "uppercase_ratio": uppercase_ratio,
        "zero_width_count": zero_width_count,
        "homoglyph_count": homoglyphs_count,
        "hidden_elements": hidden_elements,
    }
    
    feature_names = list(features.keys())
    return features, feature_names
