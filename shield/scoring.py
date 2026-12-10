"""Combines the three analysis layers into one verdict.

risk (0-100) = weighted mix of
    ML probability          (Layer 1)
    red-flag rule score     (Layer 2)
    worst link score        (Layer 3)
then two safety "floors":
    * any CRITICAL rule (asks OTP/PIN, money first, remote-app)  -> risk >= 65
    * a dangerous link (look-alike / IP / etc.)                  -> risk >= 0.9 x link score
Thresholds:  < 30 Safe   |   30-59 Suspicious   |   >= 60 Scam
"""
from dataclasses import dataclass, field
from . import classifier, rules, links

SAFE_MAX, SCAM_MIN = 30, 60

VERDICT_LABEL = {
    "safe": {"en": "Safe", "hi": "सुरक्षित", "kn": "ಸುರಕ್ಷಿತ"},
    "suspicious": {"en": "Suspicious", "hi": "संदिग्ध", "kn": "ಅನುಮಾನಾಸ್ಪದ"},
    "scam": {"en": "Scam", "hi": "ठगी", "kn": "ವಂಚನೆ"},
}
HEADLINE = {
    "safe": {"en": "No scam signs found. Still, if you were not expecting this message, check with the sender directly.",
             "hi": "ठगी के कोई संकेत नहीं मिले। फिर भी अगर यह संदेश अनपेक्षित है तो भेजने वाले से सीधे पूछ लें।",
             "kn": "ವಂಚನೆಯ ಯಾವುದೇ ಲಕ್ಷಣ ಕಂಡುಬಂದಿಲ್ಲ. ಆದರೂ ಈ ಸಂದೇಶ ನಿರೀಕ್ಷಿತವಲ್ಲದಿದ್ದರೆ ಕಳುಹಿಸಿದವರನ್ನು ನೇರವಾಗಿ ಕೇಳಿ."},
    "suspicious": {"en": "This message has some warning signs. Be careful and verify before doing anything.",
                   "hi": "इस संदेश में कुछ खतरे के संकेत हैं। कुछ भी करने से पहले सावधानी से जाँच लें।",
                   "kn": "ಈ ಸಂದೇಶದಲ್ಲಿ ಕೆಲವು ಎಚ್ಚರಿಕೆ ಲಕ್ಷಣಗಳಿವೆ. ಏನಾದರೂ ಮಾಡುವ ಮೊದಲು ಪರಿಶೀಲಿಸಿ."},
    "scam": {"en": "This is very likely a scam. Do not respond.",
             "hi": "यह लगभग निश्चित रूप से ठगी है। जवाब न दें।",
             "kn": "ಇದು ಬಹುತೇಕ ವಂಚನೆ. ಉತ್ತರಿಸಬೇಡಿ."},
}

# (condition key, {lang: text}) -- the first ones are shown first
ADVICE = {
    "no_click": {"en": "Don't click any link in this message.", "hi": "इस संदेश का कोई लिंक न खोलें।", "kn": "ಈ ಸಂದೇಶದ ಯಾವುದೇ ಲಿಂಕ್ ಒತ್ತಬೇಡಿ."},
    "no_share": {"en": "Never share your OTP, PIN, CVV or password with anyone, even if they say they are from the bank.",
                 "hi": "OTP, PIN, CVV या पासवर्ड किसी को न बताएँ, भले ही वह खुद को बैंक का बताए।",
                 "kn": "OTP, PIN, CVV ಅಥವಾ ಪಾಸ್‌ವರ್ಡ್ ಅನ್ನು ಯಾರಿಗೂ ಹೇಳಬೇಡಿ, ಬ್ಯಾಂಕ್‌ನವರು ಎಂದರೂ."},
    "no_pay": {"en": "Don't pay any 'fee', 'tax' or 'deposit' to get a loan, prize or refund.",
               "hi": "लोन, इनाम या रिफंड के लिए कोई 'फ़ीस', 'टैक्स' या 'जमा राशि' न दें।",
               "kn": "ಸಾಲ, ಬಹುಮಾನ ಅಥವಾ ರೀಫಂಡ್‌ಗಾಗಿ ಯಾವುದೇ 'ಶುಲ್ಕ', 'ತೆರಿಗೆ' ಅಥವಾ 'ಠೇವಣಿ' ಕೊಡಬೇಡಿ."},
    "no_install": {"en": "Don't install any app this person asks for. If you already did, uninstall it and call your bank now.",
                   "hi": "जो ऐप वे कहें उसे इंस्टॉल न करें। पहले कर लिया हो तो हटा दें और तुरंत बैंक को फ़ोन करें।",
                   "kn": "ಅವರು ಹೇಳುವ ಆ್ಯಪ್ ಇನ್‌ಸ್ಟಾಲ್ ಮಾಡಬೇಡಿ. ಈಗಾಗಲೇ ಮಾಡಿದ್ದರೆ ತೆಗೆದುಹಾಕಿ, ತಕ್ಷಣ ಬ್ಯಾಂಕ್‌ಗೆ ಕರೆ ಮಾಡಿ."},
    "hang_up": {"en": "No police, court or bank arrests or fines people by phone. Hang up, then call a family member.",
                "hi": "कोई पुलिस, कोर्ट या बैंक फ़ोन पर गिरफ़्तार या जुर्माना नहीं करता। फ़ोन काट दें और घर के किसी सदस्य को बताएँ।",
                "kn": "ಯಾವುದೇ ಪೊಲೀಸ್, ಕೋರ್ಟ್ ಅಥವಾ ಬ್ಯಾಂಕ್ ಫೋನ್‌ನಲ್ಲಿ ಬಂಧಿಸುವುದಿಲ್ಲ ಅಥವಾ ದಂಡ ಹಾಕುವುದಿಲ್ಲ. ಕರೆ ಕಟ್ ಮಾಡಿ, ಮನೆಯವರಿಗೆ ತಿಳಿಸಿ."},
    "call_bank": {"en": "If you are worried, call your bank on the number printed on your card or passbook, not the number in the message.",
                  "hi": "चिंता हो तो बैंक को कार्ड या पासबुक पर छपे नंबर पर फ़ोन करें, संदेश में दिए नंबर पर नहीं।",
                  "kn": "ಚಿಂತೆ ಇದ್ದರೆ ಕಾರ್ಡ್ ಅಥವಾ ಪಾಸ್‌ಬುಕ್‌ನಲ್ಲಿರುವ ನಂಬರ್‌ಗೆ ಬ್ಯಾಂಕ್‌ಗೆ ಕರೆ ಮಾಡಿ, ಸಂದೇಶದಲ್ಲಿರುವ ನಂಬರ್‌ಗೆ ಅಲ್ಲ."},
    "report": {"en": "Report it: call 1930 (National Cyber Crime Helpline) or visit cybercrime.gov.in. If you already paid or shared details, call 1930 right away.",
               "hi": "रिपोर्ट करें: 1930 (राष्ट्रीय साइबर क्राइम हेल्पलाइन) पर फ़ोन करें या cybercrime.gov.in पर जाएँ। पैसे दे दिए हों या जानकारी बता दी हो तो तुरंत 1930 पर फ़ोन करें।",
               "kn": "ದೂರು ನೀಡಿ: 1930 (ರಾಷ್ಟ್ರೀಯ ಸೈಬರ್ ಕ್ರೈಂ ಹೆಲ್ಪ್‌ಲೈನ್) ಗೆ ಕರೆ ಮಾಡಿ ಅಥವಾ cybercrime.gov.in ಗೆ ಹೋಗಿ. ಹಣ ಕೊಟ್ಟಿದ್ದರೆ ಅಥವಾ ವಿವರ ಹೇಳಿದ್ದರೆ ತಕ್ಷಣ 1930 ಗೆ ಕರೆ ಮಾಡಿ."},
    "verify": {"en": "Before acting, check with the sender through their official app, website or number.",
               "hi": "कुछ करने से पहले भेजने वाले से उनके आधिकारिक ऐप, वेबसाइट या नंबर पर पुष्टि करें।",
               "kn": "ಏನಾದರೂ ಮಾಡುವ ಮೊದಲು ಕಳುಹಿಸಿದವರನ್ನು ಅವರ ಅಧಿಕೃತ ಆ್ಯಪ್, ವೆಬ್‌ಸೈಟ್ ಅಥವಾ ನಂಬರ್‌ನಲ್ಲಿ ಪರಿಶೀಲಿಸಿ."},
    "stay_alert": {"en": "Keep your OTP and PIN private, and stay alert for messages that rush you.",
                   "hi": "OTP और PIN गोपनीय रखें और जल्दबाज़ी कराने वाले संदेशों से सावधान रहें।",
                   "kn": "OTP ಮತ್ತು PIN ಗೋಪ್ಯವಾಗಿಡಿ, ಆತುರ ಹುಟ್ಟಿಸುವ ಸಂದೇಶಗಳ ಬಗ್ಗೆ ಎಚ್ಚರದಿಂದಿರಿ."},
}


@dataclass
class Result:
    verdict: str
    risk: int
    ml_score: float
    rule_score: int
    link_score: int
    flags: list = field(default_factory=list)       # rule red flags
    links: list = field(default_factory=list)       # per-link results
    advice_keys: list = field(default_factory=list)


def _advice_keys(verdict, flag_ids, has_bad_link):
    ids = set(flag_ids)
    if verdict == "safe":
        return ["stay_alert"]
    keys = []
    if has_bad_link:
        keys.append("no_click")
    if "credential_request" in ids or "kyc" in ids or "account_threat" in ids:
        keys.append("no_share")
    if ids & {"fee_demand", "prize", "loan_offer", "task_job"}:
        keys.append("no_pay")
    if "remote_access" in ids:
        keys.append("no_install")
    if "legal_threat" in ids or "family_emergency" in ids:
        keys.append("hang_up")
    keys.append("call_bank" if verdict == "scam" or ids else "verify")
    if verdict == "scam":
        keys.append("report")
    return keys


def analyze(text: str) -> Result:
    ml = classifier.predict_proba(text) * 100
    flags, rule_score, critical = rules.analyze_rules(text)
    link_results = links.analyze_links(text)
    link_score = max((l["score"] for l in link_results), default=0)

    if link_results:
        risk = 0.35 * ml + 0.40 * rule_score + 0.25 * link_score
    elif rule_score == 0:
        risk = 0.40 * ml          # ML alone, no supporting red flag: be cautious, stay near 'Suspicious' at most
    else:
        risk = 0.45 * ml + 0.55 * rule_score
    if critical:
        risk = max(risk, 65)
    if link_score >= 30:
        risk = max(risk, 0.9 * link_score)
    risk = int(round(min(100, risk)))

    verdict = "safe" if risk < SAFE_MAX else "suspicious" if risk < SCAM_MIN else "scam"
    bad_link = any(l["score"] >= 30 for l in link_results)
    return Result(verdict, risk, round(ml, 1), rule_score, link_score, flags, link_results,
                  _advice_keys(verdict, [f["id"] for f in flags], bad_link))
