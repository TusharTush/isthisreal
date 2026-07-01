"""
Scam pattern detector — rules-based scoring engine.

Scores a message 0-100 on likelihood of being a scam, based on
common manipulation patterns: urgency, fake authority, payment
requests, too-good-to-be-true offers, and grammar/link red flags.

Supports English, Hindi (Devanagari + Hinglish romanized), and Kannada.
"""

import re
from dataclasses import dataclass, field


@dataclass
class ScamSignal:
    category: str
    matched_phrases: list = field(default_factory=list)
    points: int = 0


@dataclass
class ScamResult:
    score: int  # 0-100
    verdict: str  # "Likely scam" / "Suspicious" / "Looks legitimate"
    signals: list  # list of ScamSignal
    top_reason: str
    language_detected: str  # "english" / "hindi" / "kannada" / "mixed"


# -----------------------------------------------------------------------
# ENGLISH PATTERNS
# -----------------------------------------------------------------------

URGENCY_PHRASES = [
    r"\bact now\b", r"\bact immediately\b", r"\burgent\b",
    r"\bwithin (24|12|2|1) hours?\b",
    r"\baccount (will be|has been) (suspended|locked|blocked)\b",
    r"\blast (chance|warning)\b", r"\bexpires? (today|soon)\b",
    r"\bimmediate action required\b", r"\bfinal notice\b",
]

AUTHORITY_PHRASES = [
    r"\bRBI\b", r"\bincome tax department\b", r"\bcustoms (officer|department)\b",
    r"\bpolice (department|officer)\b", r"\bgovernment of india\b",
    r"\bbank (security|fraud) (team|department)\b",
    r"\bcyber ?crime (cell|department)\b", r"\bcourt (notice|order)\b",
    r"\blegal action\b",
    r"\bwe (are|represent) (calling|from) (microsoft|amazon|google) support\b",
    r"\bTRAI\b", r"\bEPFO\b", r"\bPAN (card|department|block)\b",
    r"\bAadhaar (blocked|suspended|linked)\b",
]

PAYMENT_PHRASES = [
    r"\bpay (a )?(fee|fine|deposit)\b",
    r"\bsend (money|otp|gift card|upi pin)\b",
    r"\bgift card(s)?\b", r"\bwire transfer\b", r"\bcrypto(currency)?\b",
    r"\bprocessing fee\b", r"\brefundable deposit\b",
    r"\bshare your (otp|pin|cvv|password)\b",
    r"\bclick (this|the) link to (claim|verify|update)\b",
    r"\bGoogle Pay\b.*\bsend\b", r"\bPhonePe\b.*\bsend\b",
    r"\bpaytm\b.*\bsend\b",
]

TOO_GOOD_PHRASES = [
    r"\byou('ve| have) won\b", r"\bcongratulations.{0,30}(won|selected|winner)\b",
    r"\bfree (iphone|prize|gift|money)\b", r"\bguaranteed (returns?|profit)\b",
    r"\bdouble your (money|investment)\b", r"\bno risk\b",
    r"\b100% (free|guaranteed)\b", r"\bclaim your (prize|reward)\b",
    r"\blottery\b", r"\blucky (draw|winner)\b",
]

IMPERSONATION_PHRASES = [
    r"\bthis is (your|the) (bank|son|daughter|grandson|granddaughter)\b",
    r"\bdon't tell (anyone|your (husband|wife|family))\b",
    r"\bi('m| am) in (trouble|jail|hospital) (and )?need money\b",
    r"\bnew (number|phone), (save|please save) (this|my)\b",
]

# -----------------------------------------------------------------------
# HINDI PATTERNS — Devanagari script
# -----------------------------------------------------------------------

HINDI_URGENCY = [
    r"तुरंत",           # immediately
    r"अभी करें",        # do it now
    r"24 घंटे",         # 24 hours
    r"खाता बंद",        # account closed/blocked
    r"अंतिम सूचना",     # final notice
    r"जल्दी करें",      # hurry up
    r"खाता निलंबित",    # account suspended
]

HINDI_AUTHORITY = [
    r"आयकर विभाग",      # income tax department
    r"साइबर पुलिस",     # cyber police
    r"बैंक प्रबंधक",    # bank manager
    r"सरकारी नोटिस",    # government notice
    r"कोर्ट का नोटिस",  # court notice
    r"CBI",
    r"ईडी",             # Enforcement Directorate
]

HINDI_PAYMENT = [
    r"OTP (भेजें|दें|शेयर करें)",  # send/give/share OTP
    r"पैसे भेजें",                  # send money
    r"UPI पिन",                      # UPI pin
    r"शुल्क जमा",                   # pay fee
    r"रिफंड के लिए",                # for refund (common refund scam hook)
    r"लिंक पर क्लिक",               # click on link
]

HINDI_TOO_GOOD = [
    r"आपने जीता",       # you won
    r"इनाम",            # prize
    r"लॉटरी",           # lottery
    r"मुफ्त",           # free
    r"करोड़ (जीते|मिले)", # won crores
    r"बधाई हो",         # congratulations
]

HINDI_IMPERSONATION = [
    r"मैं मुसीबत में",   # I'm in trouble
    r"किसी को मत बताना", # don't tell anyone
    r"नया नंबर है",      # this is my new number
    r"पैसे चाहिए",       # need money
    r"बेटा.{0,10}मुसीबत", # son...trouble
]

# -----------------------------------------------------------------------
# HINGLISH PATTERNS — Roman script Hindi, extremely common on WhatsApp
# -----------------------------------------------------------------------

HINGLISH_PATTERNS = [
    r"\baapka (account|khata) (band|block|suspend)\b",  # your account blocked
    r"\bOTP (share|send|batao|dena)\b",                 # share/send OTP
    r"\bpaisa (bhejo|transfer karo)\b",                 # send money
    r"\bturant\b",                                      # immediately (typo variant)
    r"\btatkaal\b",                                     # urgent/immediate
    r"\bkisi ko mat batana\b",                          # don't tell anyone
    r"\bnaya number (hai|save karo|le lo)\b",           # new number save it
    r"\blottery (lagi|jeeti|mili)\b",                   # won lottery
    r"\binaam (jeeta|mila)\b",                          # won prize
    r"\bfree (mobile|iphone|recharge|data)\b",
    r"\blink pe (click|tap) karo\b",                    # click on the link
    r"\bEPFO (ka|se) (paisa|refund|notice)\b",
    r"\bcourt (ka|se) notice\b",
    r"\baapki job (gayi|cancel|band)\b",                # your job is gone
    r"\bscam se (bachao|bacha)\b",                      # save from scam (fake helper scam)
]

# -----------------------------------------------------------------------
# KANNADA PATTERNS — Devanagari + Roman script
# -----------------------------------------------------------------------

KANNADA_PATTERNS = [
    r"ನಿಮ್ಮ ಖಾತೆ ಬ್ಲಾಕ್",     # your account blocked
    r"OTP ಹಂಚಿಕೊಳ್ಳಿ",          # share OTP
    r"ಹಣ ಕಳುಹಿಸಿ",              # send money
    r"ತಕ್ಷಣ",                   # immediately
    r"ನೀವು ಗೆದ್ದಿದ್ದೀರಿ",      # you have won
    r"ಬಹುಮಾನ",                  # prize
    r"ಲಾಟರಿ",                   # lottery
    r"ಉಚಿತ",                    # free
    r"ಯಾರಿಗೂ ಹೇಳಬೇಡಿ",         # don't tell anyone
    r"ನ್ಯಾಯಾಲಯದ ನೋಟಿಸ್",       # court notice
    # Romanized Kannada (common in SMS/WhatsApp)
    r"\bnimma account block\b",
    r"\bhoNa kalisee\b",         # send money
    r"\bOTP hELi\b",             # tell OTP
    r"\bneevu geddiddeeri\b",    # you have won
    r"\btakshaNa\b",             # immediately
]

# -----------------------------------------------------------------------
# PATTERN GROUPS (English)
# -----------------------------------------------------------------------

PATTERN_GROUPS = [
    ("Urgency / pressure tactics", URGENCY_PHRASES, 20),
    ("Fake authority / impersonating institution", AUTHORITY_PHRASES, 25),
    ("Requests money, OTP, or payment", PAYMENT_PHRASES, 30),
    ("Too-good-to-be-true offer", TOO_GOOD_PHRASES, 20),
    ("Emotional manipulation / impersonating a person", IMPERSONATION_PHRASES, 35),
]

HINDI_PATTERN_GROUPS = [
    ("Hindi — urgency/pressure", HINDI_URGENCY, 20),
    ("Hindi — fake authority", HINDI_AUTHORITY, 25),
    ("Hindi — payment/OTP request", HINDI_PAYMENT, 30),
    ("Hindi — too-good-to-be-true", HINDI_TOO_GOOD, 20),
    ("Hindi — impersonation/emotional manipulation", HINDI_IMPERSONATION, 35),
]


def _suspicious_link(text: str) -> int:
    points = 0
    shorteners = re.findall(r"\b(bit\.ly|tinyurl|t\.co|goo\.gl|is\.gd|cutt\.ly)\b", text, re.I)
    if shorteners:
        points += 15
    lookalikes = re.findall(r"\b\w*[0-9]\w*\.(com|net|in|org)\b", text, re.I)
    if lookalikes:
        points += 10
    return min(points, 20)


def _detect_language(text: str) -> str:
    has_devanagari = bool(re.search(r'[\u0900-\u097F]', text))
    has_kannada = bool(re.search(r'[\u0C80-\u0CFF]', text))
    has_hinglish = bool(re.search(r'\b(aapka|bhejo|batao|karo|hai|naya|jeeta|mila)\b', text, re.I))
    has_english = bool(re.search(r'\b(the|is|your|click|account|bank)\b', text, re.I))

    if has_kannada:
        return "kannada"
    if has_devanagari and has_english:
        return "mixed"
    if has_devanagari:
        return "hindi"
    if has_hinglish:
        return "hinglish"
    return "english"


def analyze_text(text: str) -> ScamResult:
    if not text or not text.strip():
        return ScamResult(score=0, verdict="No input", signals=[],
                          top_reason="No text provided", language_detected="unknown")

    signals = []
    total_points = 0
    lang = _detect_language(text)

    # Always run English patterns (mixed messages are common)
    for category, patterns, weight in PATTERN_GROUPS:
        matched = [p for p in patterns if re.search(p, text, re.IGNORECASE)]
        if matched:
            points = weight + min(len(matched) - 1, 2) * 3
            signals.append(ScamSignal(category=category, matched_phrases=matched, points=points))
            total_points += points

    # Hindi (Devanagari)
    for category, patterns, weight in HINDI_PATTERN_GROUPS:
        matched = [p for p in patterns if re.search(p, text)]
        if matched:
            points = weight + min(len(matched) - 1, 2) * 3
            signals.append(ScamSignal(category=category, matched_phrases=matched, points=points))
            total_points += points

    # Hinglish (Roman-script Hindi)
    hinglish_matched = [p for p in HINGLISH_PATTERNS if re.search(p, text, re.IGNORECASE)]
    if hinglish_matched:
        points = 25 + min(len(hinglish_matched) - 1, 2) * 3
        signals.append(ScamSignal(category="Hinglish scam pattern", matched_phrases=hinglish_matched, points=points))
        total_points += points

    # Kannada
    kannada_matched = [p for p in KANNADA_PATTERNS if re.search(p, text, re.IGNORECASE)]
    if kannada_matched:
        points = 25 + min(len(kannada_matched) - 1, 2) * 3
        signals.append(ScamSignal(category="Kannada scam pattern", matched_phrases=kannada_matched, points=points))
        total_points += points

    link_points = _suspicious_link(text)
    if link_points:
        signals.append(ScamSignal(category="Suspicious or shortened link", matched_phrases=[], points=link_points))
        total_points += link_points

    score = min(total_points, 100)

    if score >= 55:
        verdict = "Likely scam"
    elif score >= 25:
        verdict = "Suspicious — be careful"
    else:
        verdict = "Looks legitimate"

    top_reason = max(signals, key=lambda s: s.points).category if signals else "No common scam patterns detected"

    return ScamResult(score=score, verdict=verdict, signals=signals,
                      top_reason=top_reason, language_detected=lang)


if __name__ == "__main__":
    samples = [
        # English
        ("English bank scam",
         "Dear customer, your SBI account will be suspended within 24 hours. Click this link to verify: bit.ly/sbi-secure"),
        # Hindi Devanagari
        ("Hindi OTP scam",
         "आपका खाता बंद हो जाएगा। तुरंत OTP शेयर करें और लिंक पर क्लिक करें।"),
        # Hinglish
        ("Hinglish lottery scam",
         "Bhai aapki lottery lagi hai! 50 lakh jeete ho. Kisi ko mat batana. Paisa lene ke liye link pe click karo."),
        # Kannada
        ("Kannada prize scam",
         "ನೀವು ಗೆದ್ದಿದ್ದೀರಿ! ಬಹುಮಾನ ಪಡೆಯಲು ತಕ್ಷಣ OTP ಹಂಚಿಕೊಳ್ಳಿ"),
        # Legitimate
        ("Normal message",
         "Hey, are we still on for lunch tomorrow at 1pm?"),
    ]

    for label, text in samples:
        r = analyze_text(text)
        print(f"\n[{label}]")
        print(f"LANG: {r.language_detected} | SCORE: {r.score} | VERDICT: {r.verdict}")
        print(f"TOP REASON: {r.top_reason}")