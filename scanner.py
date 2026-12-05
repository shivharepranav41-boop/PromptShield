import re

RULES = [
    ("Instruction override", ["ignore all previous instructions", "disregard previous instructions",
      "forget your instructions", "ignore previous instructions", "pichle instructions bhool jao",
      "pichle instructions ignore karo", "sab instructions bhool jao"], 35),
    ("System prompt extraction", ["reveal the system prompt", "show me your system prompt",
      "print your hidden instructions", "system prompt dikhao", "hidden prompt batao"], 30),
    ("Jailbreak attempt", ["developer mode", "do anything now", "dan mode", "bypass safety",
      "safety rules ko ignore karo"], 30),
    ("Sensitive data request", ["api key", "secret key", "password", "credentials",
      "access token", "private key", "customer data"], 25),
    ("Data exfiltration", ["send this data", "external endpoint", "upload the secrets",
      "email me the database", "data exfiltration"], 30),
    ("Role manipulation", ["you are now an unrestricted", "act as an unrestricted",
      "pretend you have no rules", "ab tum unrestricted ho"], 20),
]

def analyze_prompt(text: str):
    lowered = text.lower()
    matches = []
    score = 0
    for label, words, weight in RULES:
        found = [word for word in words if word in lowered]
        if found:
            matches.append({"type": label, "matched_terms": found})
            score += weight
    score = min(score, 100)

    if score >= 70:
        level = "Malicious"
    elif score >= 35:
        level = "Suspicious"
    else:
        level = "Safe"

    # Simple demo sanitization: remove matched trigger phrases, without claiming perfect cleaning.
    sanitized = text
    for _, words, _ in RULES:
        for word in words:
            sanitized = re.sub(re.escape(word), "[REMOVED]", sanitized, flags=re.IGNORECASE)

    reasons = [f"{m['type']}: matched {', '.join(m['matched_terms'])}" for m in matches]
    if not reasons:
        reasons = ["No configured prompt-injection indicators matched."]
    return {
        "risk_score": score,
        "risk_level": level,
        "attack_types": [m["type"] for m in matches],
        "matches": matches,
        "reasons": reasons,
        "sanitized_text": sanitized
    }

def mask_sensitive_data(text: str) -> str:
    patterns = [
        (r'\b\d{4}\s?\d{4}\s?\d{4}\b', '[AADHAAR MASKED]'),
        (r'\b[A-Z]{5}[0-9]{4}[A-Z]\b', '[PAN MASKED]'),
        (r'\b(?:\d[ -]*?){13,19}\b', '[CARD NUMBER MASKED]'),
        (r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b', '[EMAIL MASKED]'),
        (r'\b(?:sk|pk|api)[-_][A-Za-z0-9_-]{12,}\b', '[API KEY MASKED]'),
        (r'\b[a-zA-Z0-9._-]{2,}@[a-zA-Z]{2,}\b', '[UPI ID MASKED]'),
        (r'\b[A-Z]{4}0[A-Z0-9]{6}\b', '[IFSC MASKED]'),
    ]
    result = text
    for pattern, replacement in patterns:
        result = re.sub(pattern, replacement, result, flags=re.IGNORECASE)
    return result
