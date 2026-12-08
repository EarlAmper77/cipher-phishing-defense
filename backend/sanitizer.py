"""
Sanitization, De-obfuscation, and Ephemeral Privacy (DLP) Module.
Eliminates adversarial evasion (zero-width characters, homoglyphs) and redacts PII before external LLM dispatch.
"""

import re
import unicodedata
from typing import Dict, Any, Tuple, List

# Unicode zero-width and invisible control characters used in evasion attacks
ZERO_WIDTH_CHARS = [
    '\u200B',  # Zero-width space
    '\u200C',  # Zero-width non-joiner
    '\u200D',  # Zero-width joiner
    '\uFEFF',  # Zero-width no-break space (BOM)
    '\u00AD',  # Soft hyphen
    '\u200E',  # Left-to-right mark
    '\u200F',  # Right-to-left mark
    '\u2028',  # Line separator
    '\u2029',  # Paragraph separator
    '\u2060',  # Word joiner
]

ZERO_WIDTH_REGEX = re.compile('[' + ''.join(ZERO_WIDTH_CHARS) + ']')
# Adversarial zero-width evasion embeds invisible chars INSIDE words (e.g. "p\u200Bassword"),
# whereas legitimate HTML emails use runs of &zwnj;&nbsp; preheader padding between spaces.
IN_WORD_ZERO_WIDTH_REGEX = re.compile(
    r'(?<=[A-Za-z0-9])[' + ''.join(ZERO_WIDTH_CHARS) + r']+(?=[A-Za-z0-9])'
)

# Common Cyrillic & Greek homoglyphs used in phishing domain spoofing
HOMOGLYPH_MAP = {
    'а': 'a', 'с': 'c', 'е': 'e', 'о': 'o', 'р': 'p', 'х': 'x', 'у': 'y',
    'і': 'i', 'ј': 'j', 'ѕ': 's', 'ԁ': 'd', 'ԛ': 'q', 'ԝ': 'w',
    'А': 'A', 'В': 'B', 'С': 'C', 'Е': 'E', 'Н': 'H', 'І': 'I', 'Ј': 'J',
    'К': 'K', 'М': 'M', 'О': 'O', 'Р': 'P', 'Т': 'T', 'Х': 'X', 'Ү': 'Y',
    'α': 'a', 'ο': 'o', 'ν': 'v', 'ρ': 'p', 'τ': 't', 'κ': 'k', 'ε': 'e',
}

# Regex for PII masking
EMAIL_REGEX = re.compile(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b')
PHONE_REGEX = re.compile(r'(\+?\d{1,3}[-.\s]?)?(\(?\d{3}\)?[-.\s]?)?\d{3}[-.\s]?\d{4}')
CREDIT_CARD_REGEX = re.compile(r'\b(?:\d{4}[-\s]?){3}\d{4}\b')
SSN_REGEX = re.compile(r'\b\d{3}-\d{2}-\d{4}\b')
API_KEY_REGEX = re.compile(r'\b(?:AIza[0-9A-Za-z-_]{35}|AQ\.[0-9A-Za-z-_]{40,}|sk-(?:live-|test-)?[a-zA-Z0-9]{10,}|ghp_[a-zA-Z0-9]{36})\b')


def strip_zero_width_chars(text: str) -> Tuple[str, int]:
    """Removes all zero-width and invisible control characters, counting stripped occurrences."""
    if not text:
        return "", 0
    matches = len(ZERO_WIDTH_REGEX.findall(text))
    cleaned = ZERO_WIDTH_REGEX.sub('', text)
    return cleaned, matches


def normalize_homoglyphs(text: str) -> Tuple[str, int]:
    """
    Applies NFKC normalization followed by cross-script confusable mapping.
    Returns normalized text and count of detected homoglyphs.
    """
    if not text:
        return "", 0
    
    # Standard NFKC decomposition/composition
    normalized = unicodedata.normalize('NFKC', text)
    
    homoglyphs_replaced = 0
    result_chars = []
    for char in normalized:
        if char in HOMOGLYPH_MAP:
            result_chars.append(HOMOGLYPH_MAP[char])
            homoglyphs_replaced += 1
        else:
            result_chars.append(char)
            
    return "".join(result_chars), homoglyphs_replaced


def count_adversarial_zero_width(text: str) -> int:
    """Counts only zero-width characters embedded inside words (ignores HTML preheader &zwnj;&nbsp; padding)."""
    if not text:
        return 0
    return sum(len(m.group(0)) for m in IN_WORD_ZERO_WIDTH_REGEX.finditer(text))


def deobfuscate_email(payload: Dict[str, Any]) -> Tuple[Dict[str, Any], Dict[str, int]]:
    """
    Executes Tier-1 adversarial de-obfuscation on email headers and body.
    Returns sanitized payload and telemetry on detected evasion artifacts.
    """
    body = payload.get("body", "")
    subject = payload.get("subject", "")
    sender = payload.get("sender", "")
    reply_to = payload.get("reply_to", "")
    
    body_adv_zw = count_adversarial_zero_width(body)
    subj_adv_zw = count_adversarial_zero_width(subject)
    sender_adv_zw = count_adversarial_zero_width(sender)
    reply_adv_zw = count_adversarial_zero_width(reply_to)

    body_clean, _ = strip_zero_width_chars(body)
    subj_clean, _ = strip_zero_width_chars(subject)
    sender_clean, _ = strip_zero_width_chars(sender)
    reply_clean, _ = strip_zero_width_chars(reply_to)
    
    body_norm, body_hg = normalize_homoglyphs(body_clean)
    subj_norm, subj_hg = normalize_homoglyphs(subj_clean)
    sender_norm, sender_hg = normalize_homoglyphs(sender_clean)
    reply_norm, reply_hg = normalize_homoglyphs(reply_clean)
    
    sanitized = {
        **payload,
        "body": body_norm,
        "subject": subj_norm,
        "sender": sender_norm,
        "reply_to": reply_norm,
    }
    
    telemetry = {
        "zero_width_characters_detected": body_adv_zw + subj_adv_zw + sender_adv_zw + reply_adv_zw,
        "homoglyphs_detected": body_hg + subj_hg + sender_hg + reply_hg,
    }
    
    return sanitized, telemetry


def sanitize_pii_for_llm(text: str, keep_domains: bool = True) -> str:
    """
    Ephemeral DLP Gateway: Masks sensitive PII prior to external LLM dispatch.
    Preserves top-level domain contexts while sanitizing mailbox usernames.
    """
    if not text:
        return ""
    
    # Scrub credit cards and SSNs
    scrubbed = CREDIT_CARD_REGEX.sub('[REDACTED_CREDIT_CARD]', text)
    scrubbed = SSN_REGEX.sub('[REDACTED_SSN]', scrubbed)
    scrubbed = API_KEY_REGEX.sub('[REDACTED_SECRET]', scrubbed)
    scrubbed = PHONE_REGEX.sub('[REDACTED_PHONE]', scrubbed)
    
    # Mask email userboxes but preserve domains for phishing context
    def mask_email(match):
        full = match.group(0)
        parts = full.split('@')
        if len(parts) == 2 and keep_domains:
            return f"[USER]@{parts[1]}"
        return "[REDACTED_EMAIL]"

    scrubbed = EMAIL_REGEX.sub(mask_email, scrubbed)
    return scrubbed
