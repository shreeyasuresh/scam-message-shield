"""Layer 2 - Red-flag rules.

Each rule = regex patterns + a weight + a plain-language explanation in
English / Hindi / Kannada. A rule that fires becomes a "red flag" shown to the user.
`critical` rules are the ones real scams almost always contain (asking for an
OTP/PIN, asking for money first, asking to install a remote-access app).
"""
import re
from dataclasses import dataclass

F = re.I | re.S


@dataclass
class Rule:
    id: str
    weight: int
    critical: bool
    patterns: list
    title: dict
    why: dict


def _c(*pats):
    return [re.compile(p, F) for p in pats]


RULES = [
    Rule("urgency", 15, False,
         _c(r"\b(urgent(ly)?|immediately|right now|tonight|last chance|hurry|act now|limited time|before midnight|asap)\b",
            r"\bwithin \d+\s?(hours?|hrs?|mins?|minutes?)\b", r"\bin \d+ (hours?|hrs?)\b",
            r"\bexpires? (today|tonight|soon)\b", r"\boffer (valid|ends)\b", r"\bonly \d+ (hours?|hrs?)\b",
            r"\b(turant|fauran|jaldi|abhi)\b"),
         {"en": "Rushes you", "hi": "जल्दबाज़ी का दबाव", "kn": "ಆತುರ ಹುಟ್ಟಿಸುವ ಒತ್ತಡ"},
         {"en": "This message rushes you ('immediately', 'last chance', 'within 24 hours'). Scammers create panic so you act before you think. Real banks don't do that.",
          "hi": "यह संदेश आपको सोचने का समय नहीं देता ('तुरंत', 'आज ही')। ठग हड़बड़ी मचाते हैं ताकि आप बिना सोचे कदम उठा लें। असली बैंक ऐसा नहीं करते।",
          "kn": "ಈ ಸಂದೇಶ ನಿಮಗೆ ಯೋಚಿಸಲು ಸಮಯ ಕೊಡುತ್ತಿಲ್ಲ ('ತಕ್ಷಣ', 'ಇಂದೇ'). ವಂಚಕರು ಆತುರ ಹುಟ್ಟಿಸಿ ನೀವು ಯೋಚಿಸದೆ ಕ್ರಮ ತೆಗೆದುಕೊಳ್ಳುವಂತೆ ಮಾಡುತ್ತಾರೆ. ನಿಜವಾದ ಬ್ಯಾಂಕ್‌ಗಳು ಹೀಗೆ ಮಾಡುವುದಿಲ್ಲ."}),

    Rule("account_threat", 20, False,
         _c(r"will be (permanently )?(blocked|suspended|deactivated|disconnected|freezed|frozen|closed|cut|terminated)",
            r"\bto avoid (block|suspension|penalty|disconnection|cancellation)",
            r"\b(else|otherwise|or else)\b.{0,30}(blocked|cut|suspended|legal|arrest)",
            r"\b(is|has been) (blocked|suspended)\b", r"permanent(ly)? block", r"band ho (jayega|jaega)"),
         {"en": "Threatens to block your account", "hi": "खाता बंद होने की धमकी", "kn": "ಖಾತೆ ಬ್ಲಾಕ್ ಆಗುವ ಬೆದರಿಕೆ"},
         {"en": "The message says your account, card or SIM will be blocked. This is a fear tactic. Real banks warn you in the app or by letter, and never ask you to fix it through an SMS link.",
          "hi": "संदेश कहता है कि आपका खाता, कार्ड या सिम बंद हो जाएगा। यह डराने की चाल है। असली बैंक SMS लिंक से कुछ ठीक करने को नहीं कहते।",
          "kn": "ನಿಮ್ಮ ಖಾತೆ, ಕಾರ್ಡ್ ಅಥವಾ ಸಿಮ್ ಬ್ಲಾಕ್ ಆಗುತ್ತದೆ ಎಂದು ಹೇಳಿ ಭಯ ಹುಟ್ಟಿಸಲಾಗಿದೆ. ನಿಜವಾದ ಬ್ಯಾಂಕ್ SMS ಲಿಂಕ್ ಮೂಲಕ ಸರಿಪಡಿಸಲು ಹೇಳುವುದಿಲ್ಲ."}),

    Rule("kyc", 20, False,
         _c(r"\bkyc\b.{0,60}(update|expire|pending|incomplete|verify|complete|block|suspend)",
            r"(update|complete|verify)\w*.{0,30}\bkyc\b",
            r"\bpan\b.{0,40}(update|link|suspend|verify|block)",
            r"aadhaar.{0,30}(update|link|verify|block)"),
         {"en": "KYC update excuse", "hi": "KYC अपडेट का बहाना", "kn": "KYC ಅಪ್‌ಡೇಟ್ ನೆಪ"},
         {"en": "'Update your KYC' by link or phone is the most common bank scam in India. Genuine KYC is done at your bank branch or in the bank's official app.",
          "hi": "लिंक या फ़ोन पर 'KYC अपडेट' कहना भारत में सबसे आम ठगी है। असली KYC बैंक की शाखा या आधिकारिक ऐप में होता है।",
          "kn": "ಲಿಂಕ್ ಅಥವಾ ಫೋನ್ ಮೂಲಕ 'KYC ಅಪ್‌ಡೇಟ್' ಹೇಳುವುದು ಅತಿ ಸಾಮಾನ್ಯ ವಂಚನೆ. ನಿಜವಾದ KYC ಬ್ಯಾಂಕ್ ಶಾಖೆ ಅಥವಾ ಅಧಿಕೃತ ಆ್ಯಪ್‌ನಲ್ಲಿ ಆಗುತ್ತದೆ."}),

    Rule("credential_request", 40, True,
         _c(r"\b(shar(e|ing)|send(ing)?|tell|give|provide|enter|submit|reply with|read out|bataiye|batao|bhejein|dijiye)\b.{0,50}?\b(otp|pin|cvv|password|card number|card details|bank details|account number|login details|aadhaar|upi pin)\b"),
         {"en": "Asks for OTP / PIN / password", "hi": "OTP / PIN / पासवर्ड माँगा गया", "kn": "OTP / PIN / ಪಾಸ್‌ವರ್ಡ್ ಕೇಳಲಾಗಿದೆ"},
         {"en": "It asks you to share an OTP, PIN, password or card details. No bank, company or government office ever needs these from you. Anyone who has them can empty your account.",
          "hi": "यह आपसे OTP, PIN, पासवर्ड या कार्ड की जानकारी माँगता है। कोई बैंक या सरकारी दफ़्तर इन्हें नहीं माँगता। ये किसी के पास हों तो आपका खाता खाली हो सकता है।",
          "kn": "ಇದು OTP, PIN, ಪಾಸ್‌ವರ್ಡ್ ಅಥವಾ ಕಾರ್ಡ್ ವಿವರ ಕೇಳುತ್ತಿದೆ. ಯಾವುದೇ ಬ್ಯಾಂಕ್ ಅಥವಾ ಸರ್ಕಾರಿ ಕಚೇರಿ ಇವನ್ನು ಕೇಳುವುದಿಲ್ಲ. ಇವು ಬೇರೆಯವರಿಗೆ ಸಿಕ್ಕರೆ ನಿಮ್ಮ ಖಾತೆ ಖಾಲಿಯಾಗಬಹುದು."}),

    Rule("fee_demand", 40, True,
         _c(r"\b(processing|registration|verification|clearance|insurance|redelivery|file|advance|release|activation) (fee|fees|charges?)\b",
            r"\b(pay|deposit|transfer|send|bhar(ein)?)\b[^.]{0,30}?(rs\.?|₹|inr)\s?[\d,]+[^.]{0,40}?(tax|gst|charges?|fee|fees|insurance|deposit|registration|verification)",
            r"\bdeposit (rs\.?|₹|inr)\s?[\d,]+",
            r"\bpay\b[^.]{0,20}(rs\.?|₹|inr)\s?[\d,]+[^.]{0,20}(clearance|redelivery|customs|delivery|release)",
            r"\btransfer\b[^.]{0,50}(safe account|rbi|verification account|escrow)"),
         {"en": "Asks for money first", "hi": "पहले पैसे माँगे जा रहे हैं", "kn": "ಮೊದಲೇ ಹಣ ಕೇಳಲಾಗಿದೆ"},
         {"en": "It asks you to pay a fee, tax or deposit before you receive a loan, prize or refund. A real prize or refund never needs money from you first. That is how the money gets stolen.",
          "hi": "लोन, इनाम या रिफंड पाने से पहले फ़ीस, टैक्स या जमा राशि माँगी जा रही है। असली इनाम या रिफंड के लिए पहले पैसे नहीं देने पड़ते। ठग इसी तरह पैसे ऐंठते हैं।",
          "kn": "ಸಾಲ, ಬಹುಮಾನ ಅಥವಾ ರೀಫಂಡ್ ಪಡೆಯುವ ಮೊದಲು ಶುಲ್ಕ, ತೆರಿಗೆ ಅಥವಾ ಠೇವಣಿ ಕೇಳಲಾಗಿದೆ. ನಿಜವಾದ ಬಹುಮಾನ ಅಥವಾ ರೀಫಂಡ್‌ಗೆ ಮೊದಲು ಹಣ ಕೊಡಬೇಕಿಲ್ಲ. ವಂಚಕರು ಹೀಗೆಯೇ ಹಣ ಕದಿಯುತ್ತಾರೆ."}),

    Rule("prize", 30, False,
         _c(r"\byou (have )?won\b", r"\byou are the (lucky )?winner\b", r"\blucky (draw|winner)\b", r"\blottery\b",
            r"congratulations?.{0,60}(won|selected|winner|reward|prize|cashback)",
            r"\bselected for\b", r"\bclaim (your )?(prize|reward|gift|amount|money)\b", r"\bfree gift\b",
            r"\b(cashback|reward) of\b", r"\bwin (rs|₹)", r"\b(jeet(a|e)|inaam)\b"),
         {"en": "'You won' bait", "hi": "इनाम जीतने का लालच", "kn": "ಬಹುಮಾನದ ಆಮಿಷ"},
         {"en": "It says you won a prize, lottery or reward. You cannot win a contest you never entered. This is greed bait to get your money or details.",
          "hi": "संदेश कहता है कि आपने इनाम या लॉटरी जीती है। जिस लॉटरी में आपने भाग नहीं लिया, उसमें आप नहीं जीत सकते। यह लालच देकर पैसे या जानकारी लेने की चाल है।",
          "kn": "ನೀವು ಬಹುಮಾನ ಅಥವಾ ಲಾಟರಿ ಗೆದ್ದಿದ್ದೀರಿ ಎಂದು ಹೇಳುತ್ತದೆ. ನೀವು ಭಾಗವಹಿಸದ ಸ್ಪರ್ಧೆಯಲ್ಲಿ ಗೆಲ್ಲಲು ಸಾಧ್ಯವಿಲ್ಲ. ಇದು ಆಸೆ ತೋರಿಸಿ ಹಣ ಅಥವಾ ವಿವರ ಪಡೆಯುವ ತಂತ್ರ."}),

    Rule("loan_offer", 20, False,
         _c(r"pre-?approved", r"loan (approved|sanctioned|offer)", r"instant (loan|cash)",
            r"\bno (documents?|cibil|collateral|credit check)\b", r"low cibil", r"guaranteed (loan|approval)",
            r"without (any )?documents", r"\bloan\b.{0,30}(0%|zero interest)"),
         {"en": "Too-good loan offer", "hi": "बिना दस्तावेज़ वाला लोन", "kn": "ದಾಖಲೆ ಇಲ್ಲದ ಸಾಲದ ಆಮಿಷ"},
         {"en": "'Pre-approved', 'no documents' or 'instant' loans are bait. Real lenders registered with the RBI check your documents and never promise a loan to a stranger.",
          "hi": "'प्री-अप्रूव्ड', 'बिना कागज़' या 'तुरंत' लोन लालच हैं। RBI से पंजीकृत संस्थाएँ दस्तावेज़ जाँचती हैं और किसी अनजान को लोन का वादा नहीं करतीं।",
          "kn": "'ಪ್ರೀ-ಅಪ್ರೂವ್ಡ್', 'ದಾಖಲೆ ಬೇಡ' ಅಥವಾ 'ತಕ್ಷಣ' ಸಾಲ ಎಂಬುದು ಆಮಿಷ. RBI ನೋಂದಾಯಿತ ಸಂಸ್ಥೆಗಳು ದಾಖಲೆ ಪರಿಶೀಲಿಸುತ್ತವೆ, ಅಪರಿಚಿತರಿಗೆ ಸಾಲದ ಭರವಸೆ ಕೊಡುವುದಿಲ್ಲ."}),

    Rule("legal_threat", 30, False,
         _c(r"\b(digital arrest|arrest|warrant|legal action|court notice|cyber ?crime|cbi|money laundering|illegal (items|activity)|seized|customs|custody|narcotics)\b",
            r"\bpolice\b", r"safe account", r"(do not|don't) disconnect", r"stay on the line"),
         {"en": "Threat of arrest / legal action", "hi": "गिरफ़्तारी या कानूनी कार्रवाई की धमकी", "kn": "ಬಂಧನ / ಕಾನೂನು ಕ್ರಮದ ಬೆದರಿಕೆ"},
         {"en": "It threatens arrest, police or customs action. This is the 'digital arrest' scam. No agency arrests people over a call or video call, and none asks you to transfer money to a 'safe account'.",
          "hi": "यह गिरफ़्तारी, पुलिस या कस्टम की धमकी देता है। यह 'डिजिटल अरेस्ट' ठगी है। कोई एजेंसी फ़ोन या वीडियो कॉल पर गिरफ़्तार नहीं करती और 'सेफ़ अकाउंट' में पैसे नहीं मँगवाती।",
          "kn": "ಬಂಧನ, ಪೊಲೀಸ್ ಅಥವಾ ಕಸ್ಟಮ್ಸ್ ಕ್ರಮದ ಬೆದರಿಕೆ ಇದೆ. ಇದು 'ಡಿಜಿಟಲ್ ಅರೆಸ್ಟ್' ವಂಚನೆ. ಯಾವುದೇ ಸಂಸ್ಥೆ ಫೋನ್ ಅಥವಾ ವಿಡಿಯೋ ಕರೆಯಲ್ಲಿ ಬಂಧಿಸುವುದಿಲ್ಲ, 'ಸೇಫ್ ಅಕೌಂಟ್'ಗೆ ಹಣ ಕಳುಹಿಸಲು ಹೇಳುವುದಿಲ್ಲ."}),

    Rule("remote_access", 45, True,
         _c(r"\b(anydesk|teamviewer|quicksupport|rustdesk|screen ?share)\b", r"remote (access|support)",
            r"\b(install|download)\b.{0,30}\b(app|apk)\b"),
         {"en": "Asks you to install a remote-control app", "hi": "रिमोट ऐप इंस्टॉल करने को कहा", "kn": "ರಿಮೋಟ್ ಆ್ಯಪ್ ಇನ್‌ಸ್ಟಾಲ್ ಮಾಡಲು ಹೇಳಲಾಗಿದೆ"},
         {"en": "It asks you to install an app (like AnyDesk) or a special 'KYC app'. These let a scammer see your screen and empty your bank account. Only install apps from the official Play Store / App Store page of your bank.",
          "hi": "यह आपसे AnyDesk जैसा या कोई 'KYC ऐप' इंस्टॉल करने को कहता है। इससे ठग आपकी स्क्रीन देखकर खाता खाली कर सकते हैं। ऐप केवल अपने बैंक के आधिकारिक Play Store / App Store पेज से लें।",
          "kn": "AnyDesk ತರಹದ ಅಥವಾ ವಿಶೇಷ 'KYC ಆ್ಯಪ್' ಇನ್‌ಸ್ಟಾಲ್ ಮಾಡಲು ಹೇಳುತ್ತದೆ. ಇದರಿಂದ ವಂಚಕರು ನಿಮ್ಮ ಪರದೆ ನೋಡಿ ಖಾತೆ ಖಾಲಿ ಮಾಡಬಹುದು. ಆ್ಯಪ್‌ಗಳನ್ನು ನಿಮ್ಮ ಬ್ಯಾಂಕ್‌ನ ಅಧಿಕೃತ Play Store / App Store ಪುಟದಿಂದ ಮಾತ್ರ ಪಡೆಯಿರಿ."}),

    Rule("contact_unknown", 15, False,
         _c(r"\b(whatsapp|telegram)\b", r"\bpress \d\b", r"\bcontact (the )?(claim|officer|agent)\b",
            r"\bcall (this |the |on )?(number )?\+?(91)?[\s-]?[6-9]\d{9}\b"),
         {"en": "Pushes you to an unknown number / chat", "hi": "अनजान नंबर / WhatsApp पर बुलाया", "kn": "ಅಪರಿಚಿತ ನಂಬರ್ / WhatsApp ಗೆ ಕರೆದಿದೆ"},
         {"en": "It sends you to an unknown phone number, WhatsApp or Telegram. Real organisations are reached through the number on your card, passbook or official website.",
          "hi": "यह आपको अनजान फ़ोन नंबर, WhatsApp या Telegram पर बुलाता है। असली संस्थाओं से आपके कार्ड, पासबुक या आधिकारिक वेबसाइट के नंबर पर बात होती है।",
          "kn": "ಅಪರಿಚಿತ ಫೋನ್ ನಂಬರ್, WhatsApp ಅಥವಾ Telegram ಗೆ ಕರೆಯುತ್ತದೆ. ನಿಜವಾದ ಸಂಸ್ಥೆಗಳನ್ನು ಕಾರ್ಡ್, ಪಾಸ್‌ಬುಕ್ ಅಥವಾ ಅಧಿಕೃತ ವೆಬ್‌ಸೈಟ್‌ನ ನಂಬರ್‌ನಲ್ಲಿ ಸಂಪರ್ಕಿಸಿ."}),

    Rule("task_job", 40, True,
         _c(r"(part[- ]time|work from home|wfh).{0,60}(earn|income|salary|per (day|month)|daily)",
            r"\bearn (rs\.?|₹)?\s?[\d,]+.{0,25}(daily|per day|every day|per month|monthly)",
            r"\blik(e|ing) (youtube|instagram)", r"\bsimple tasks?\b", r"\bcomplete \d+ .{0,15}tasks?\b",
            r"\brating hotels?\b"),
         {"en": "Easy-money job bait", "hi": "घर बैठे कमाई का झाँसा", "kn": "ಮನೆಯಿಂದ ಸುಲಭ ಗಳಿಕೆಯ ಆಮಿಷ"},
         {"en": "'Earn thousands daily by liking videos or doing simple tasks' is a known scam. They pay a small amount first, then make you deposit larger sums.",
          "hi": "'वीडियो लाइक करके या आसान टास्क से रोज़ हज़ारों कमाएँ' एक जानी-पहचानी ठगी है। पहले थोड़े पैसे देते हैं, फिर बड़ी रकम जमा करवाते हैं।",
          "kn": "'ವಿಡಿಯೋ ಲೈಕ್ ಮಾಡಿ ಅಥವಾ ಸುಲಭ ಟಾಸ್ಕ್ ಮಾಡಿ ದಿನಕ್ಕೆ ಸಾವಿರಾರು ಗಳಿಸಿ' ಎಂಬುದು ಗೊತ್ತಿರುವ ವಂಚನೆ. ಮೊದಲು ಸ್ವಲ್ಪ ಹಣ ಕೊಟ್ಟು ನಂತರ ದೊಡ್ಡ ಮೊತ್ತ ಹಾಕಿಸಿಕೊಳ್ಳುತ್ತಾರೆ."}),

    Rule("refund_mistake", 20, False,
         _c(r"by mistake.{0,40}(return|send|refund)", r"return the money",
            r"\brefund\b.{0,30}(approved|pending|claim|credit)", r"(approved|claim|receive).{0,30}\brefund\b"),
         {"en": "Refund / 'sent by mistake' excuse", "hi": "रिफंड / 'गलती से पैसे आए' का बहाना", "kn": "ರೀಫಂಡ್ / 'ತಪ್ಪಾಗಿ ಬಂದ ಹಣ' ನೆಪ"},
         {"en": "Refund claims or 'money sent by mistake, please return it' are used to get your bank details or money. Check your bank app yourself; don't use the link or number given.",
          "hi": "रिफंड या 'गलती से पैसे आ गए, लौटा दीजिए' जैसे संदेश आपकी बैंक जानकारी या पैसे लेने के लिए होते हैं। अपने बैंक ऐप में खुद जाँचें, दिया गया लिंक या नंबर इस्तेमाल न करें।",
          "kn": "ರೀಫಂಡ್ ಅಥವಾ 'ತಪ್ಪಾಗಿ ಹಣ ಬಂದಿದೆ, ಹಿಂತಿರುಗಿಸಿ' ಎಂಬ ಸಂದೇಶಗಳು ನಿಮ್ಮ ಬ್ಯಾಂಕ್ ವಿವರ ಅಥವಾ ಹಣ ಪಡೆಯಲು ಇರುತ್ತವೆ. ನಿಮ್ಮ ಬ್ಯಾಂಕ್ ಆ್ಯಪ್‌ನಲ್ಲಿ ನೀವೇ ಪರಿಶೀಲಿಸಿ; ಕೊಟ್ಟ ಲಿಂಕ್ ಅಥವಾ ನಂಬರ್ ಬಳಸಬೇಡಿ."}),

    Rule("family_emergency", 25, False,
         _c(r"\b(son|daughter|brother|husband|wife|father|mother|relative)\b.{0,40}(accident|custody|arrested|hospital|kidnap)"),
         {"en": "Family emergency story", "hi": "रिश्तेदार की मुसीबत की कहानी", "kn": "ಮನೆಯವರ ತೊಂದರೆಯ ಕಥೆ"},
         {"en": "A family member 'in trouble' who needs money at once is a common trick. Call that person directly on their own number before doing anything.",
          "hi": "घर का कोई सदस्य 'मुसीबत' में है और तुरंत पैसे चाहिए, यह एक आम चाल है। कुछ भी करने से पहले उस व्यक्ति को उसके अपने नंबर पर फ़ोन करें।",
          "kn": "ಮನೆಯವರು 'ತೊಂದರೆಯಲ್ಲಿದ್ದಾರೆ', ತಕ್ಷಣ ಹಣ ಬೇಕು ಎಂಬುದು ಸಾಮಾನ್ಯ ತಂತ್ರ. ಏನಾದರೂ ಮಾಡುವ ಮೊದಲು ಆ ವ್ಯಕ್ತಿಗೆ ಅವರದೇ ನಂಬರ್‌ಗೆ ಕರೆ ಮಾಡಿ."}),
]

# Only counted when other red flags already exist (a genuine SMS can name a bank too).
IMPERSONATION = Rule(
    "impersonation", 10, False,
    _c(r"\b(sbi|state bank|hdfc|icici|axis bank|kotak|pnb|bank of baroda|rbi|reserve bank|paytm|phonepe|gpay|google pay|amazon|flipkart|netflix|jio|airtel|vodafone|trai|income tax|customs|fedex|dtdc|blue dart|india post|electricity (dept|department|board)|bescom|police|cbi|irctc|fastag|uidai|npci|kbc)\b"),
    {"en": "Uses a trusted name", "hi": "भरोसेमंद नाम का इस्तेमाल", "kn": "ನಂಬಿಕಸ್ಥ ಹೆಸರಿನ ಬಳಕೆ"},
    {"en": "It uses the name of a bank, company or government body to look trustworthy. Anyone can type a bank's name in an SMS, so the name proves nothing.",
     "hi": "भरोसा दिलाने के लिए बैंक, कंपनी या सरकारी विभाग का नाम लिखा गया है। SMS में कोई भी किसी बैंक का नाम लिख सकता है, इसलिए नाम देखकर भरोसा न करें।",
     "kn": "ನಂಬಿಕೆ ಬರಲು ಬ್ಯಾಂಕ್, ಕಂಪನಿ ಅಥವಾ ಸರ್ಕಾರಿ ಇಲಾಖೆಯ ಹೆಸರು ಬಳಸಲಾಗಿದೆ. SMS ನಲ್ಲಿ ಯಾರು ಬೇಕಾದರೂ ಬ್ಯಾಂಕ್ ಹೆಸರು ಬರೆಯಬಹುದು, ಹೆಸರು ನೋಡಿ ನಂಬಬೇಡಿ."})

_NEG = re.compile(r"(do not|don't|dont|never|no|not|without|mat|nahi|na)\s+(?:\w+\s+){0,1}$", re.I)


def _negated(text: str, start: int) -> bool:
    """True if the match is preceded by 'do not' / 'never' etc. so that genuine
    warnings like 'Do not share your OTP' are NOT flagged."""
    return bool(_NEG.search(text[max(0, start - 18):start]))


def _first_hit(rule: Rule, text: str):
    for pat in rule.patterns:
        for m in pat.finditer(text):
            if not _negated(text, m.start()):
                return m.group(0).strip()
    return None


def analyze_rules(text: str):
    """Return (flags, rule_score 0-100, has_critical)."""
    flags, total, critical = [], 0, False
    for rule in RULES:
        hit = _first_hit(rule, text)
        if hit:
            flags.append({"id": rule.id, "title": rule.title, "why": rule.why,
                          "weight": rule.weight, "critical": rule.critical, "evidence": hit[:80]})
            total += rule.weight
            critical = critical or rule.critical
    # context-dependent rule
    if total >= 20 or "http" in text.lower():
        hit = _first_hit(IMPERSONATION, text)
        if hit:
            flags.append({"id": IMPERSONATION.id, "title": IMPERSONATION.title, "why": IMPERSONATION.why,
                          "weight": IMPERSONATION.weight, "critical": False, "evidence": hit})
            total += IMPERSONATION.weight
    return flags, min(100, total), critical
