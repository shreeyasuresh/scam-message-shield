"""Layer 3 - Link checker (no internet needed).

Looks only at the *shape* of a link: shortened URL, look-alike of a real bank's
domain, odd ending (.xyz, .top ...), IP address, many hyphens, etc.
It cannot tell whether a page is live or what it contains - that is a stated limitation.
"""
import re
from urllib.parse import urlparse
import tldextract

# suffix_list_urls=() -> use the list bundled with the library, so it works offline
_extract = tldextract.TLDExtract(suffix_list_urls=())

# brand keyword -> set of OFFICIAL registered domains
OFFICIAL = {
    "sbi": {"sbi.co.in", "onlinesbi.sbi", "onlinesbi.com", "sbicard.com", "yonosbi.com", "sbi.bank.in"},
    "hdfc": {"hdfcbank.com", "hdfc.com", "hdfcbank.in", "hdfclife.com"},
    "icici": {"icicibank.com", "icicidirect.com", "icicilombard.com", "iciciprulife.com"},
    "axis": {"axisbank.com"},
    "kotak": {"kotak.com"},
    "pnb": {"pnbindia.in"},
    "paytm": {"paytm.com"},
    "phonepe": {"phonepe.com"},
    "amazon": {"amazon.in", "amazon.com"},
    "flipkart": {"flipkart.com"},
    "netflix": {"netflix.com"},
    "irctc": {"irctc.co.in"},
    "rbi": {"rbi.org.in"},
    "incometax": {"incometax.gov.in", "incometaxindia.gov.in"},
    "uidai": {"uidai.gov.in"},
    "indiapost": {"indiapost.gov.in"},
    "jio": {"jio.com"},
    "airtel": {"airtel.in"},
    "bescom": {"bescom.co.in", "bescom.org"},
    "npci": {"npci.org.in"},
}
ALL_OFFICIAL = set().union(*OFFICIAL.values())

SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "rb.gy", "cutt.ly", "is.gd", "shorturl.at", "ow.ly",
              "tiny.cc", "t.me", "wa.me", "bitly.com", "s.id"}
BAD_TLDS = {"xyz", "top", "club", "online", "site", "icu", "vip", "live", "click", "link", "buzz", "cfd", "sbs",
            "work", "tk", "ml", "ga", "cf", "gq", "monster", "rest", "fun", "shop", "store"}
KEYWORDS = re.compile(r"kyc|verify|update|secure|login|claim|reward|refund|bonus|gift|lucky|offer|prize|bill|pay|loan|cash", re.I)

URL_RE = re.compile(
    r"(?<![@\w])((?:https?://|www\.)[^\s<>\"']+"
    r"|(?:bit\.ly|tinyurl\.com|t\.co|goo\.gl|rb\.gy|cutt\.ly|is\.gd|shorturl\.at|ow\.ly|tiny\.cc|t\.me|wa\.me)/[^\s<>\"']+"
    r"|(?:[a-z0-9-]+\.)+(?:com|in|org|net|co|xyz|top|club|online|site|icu|vip|live|click|link|buzz|cfd|sbs|work|app|sbi|gov\.in|nic\.in|co\.in)(?:/[^\s<>\"']*)?)",
    re.I)


def _lev(a: str, b: str) -> int:
    """Edit distance (how many single-letter changes turn a into b)."""
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def _brand_in_label(brand: str, label: str) -> bool:
    if len(brand) >= 5:
        return brand in label
    toks = [t for t in re.split(r"[-_\d]+", label) if t]
    return any(t == brand or (t.endswith(brand) and t.startswith(("online", "yono", "my"))) for t in toks)


# flag texts: id -> (weight, {lang: text with {d} for domain})
T = {
    "shortener": (35,
        {"en": "'{d}' is a shortened link. It hides where it really goes. Don't tap shortened links from unknown senders.",
         "hi": "'{d}' छोटा किया हुआ लिंक है। इसमें पता नहीं चलता कि यह असल में कहाँ ले जाएगा। अनजान भेजने वाले के छोटे लिंक न खोलें।",
         "kn": "'{d}' ಚಿಕ್ಕ ಮಾಡಿದ ಲಿಂಕ್. ಇದು ನಿಜವಾಗಿ ಎಲ್ಲಿಗೆ ಹೋಗುತ್ತದೆ ಎಂದು ತಿಳಿಯುವುದಿಲ್ಲ. ಅಪರಿಚಿತರ ಚಿಕ್ಕ ಲಿಂಕ್‌ಗಳನ್ನು ತೆರೆಯಬೇಡಿ."}),
    "ip": (50,
        {"en": "The link uses a number address instead of a name. Real banks and shops never do this.",
         "hi": "लिंक में नाम की जगह नंबर वाला पता है। असली बैंक या दुकानें ऐसा नहीं करतीं।",
         "kn": "ಲಿಂಕ್‌ನಲ್ಲಿ ಹೆಸರಿನ ಬದಲು ಸಂಖ್ಯೆಯ ವಿಳಾಸ ಇದೆ. ನಿಜವಾದ ಬ್ಯಾಂಕ್ ಅಥವಾ ಅಂಗಡಿಗಳು ಹೀಗೆ ಮಾಡುವುದಿಲ್ಲ."}),
    "lookalike": (55,
        {"en": "'{d}' pretends to be {b} but it is NOT the official site. The official site is one of: {o}.",
         "hi": "'{d}' खुद को {b} बताता है पर यह आधिकारिक साइट नहीं है। असली साइट: {o}।",
         "kn": "'{d}' {b} ಎಂದು ತೋರಿಸಿಕೊಳ್ಳುತ್ತದೆ ಆದರೆ ಇದು ಅಧಿಕೃತ ಸೈಟ್ ಅಲ್ಲ. ಅಧಿಕೃತ ಸೈಟ್: {o}."}),
    "typosquat": (55,
        {"en": "'{d}' looks almost the same as the real site '{o}' with a letter changed. This is a copy-cat trick.",
         "hi": "'{d}' असली साइट '{o}' जैसा दिखता है पर एक अक्षर बदला हुआ है। यह नकली साइट की चाल है।",
         "kn": "'{d}' ನಿಜವಾದ ಸೈಟ್ '{o}' ತರಹವೇ ಕಾಣುತ್ತದೆ ಆದರೆ ಒಂದು ಅಕ್ಷರ ಬದಲಾಗಿದೆ. ಇದು ನಕಲಿ ಸೈಟ್‌ನ ತಂತ್ರ."}),
    "tld": (30,
        {"en": "The ending '.{t}' is cheap and very common in scam websites. Banks use .com, .co.in, .bank.in or .gov.in.",
         "hi": "'.{t}' जैसे अंत वाली साइटें सस्ती होती हैं और ठगी में बहुत इस्तेमाल होती हैं। बैंक .com, .co.in, .bank.in या .gov.in इस्तेमाल करते हैं।",
         "kn": "'.{t}' ಅಂತ್ಯದ ಸೈಟ್‌ಗಳು ಅಗ್ಗ ಮತ್ತು ವಂಚನೆಯಲ್ಲಿ ಹೆಚ್ಚು ಬಳಕೆಯಾಗುತ್ತವೆ. ಬ್ಯಾಂಕ್‌ಗಳು .com, .co.in, .bank.in ಅಥವಾ .gov.in ಬಳಸುತ್ತವೆ."}),
    "keywords": (15,
        {"en": "The web address contains bait words like 'kyc', 'verify', 'update' or 'claim'. Real bank addresses are short and plain.",
         "hi": "वेब पते में 'kyc', 'verify', 'update', 'claim' जैसे लालच/डर वाले शब्द हैं। असली बैंक के पते सीधे और छोटे होते हैं।",
         "kn": "ವೆಬ್ ವಿಳಾಸದಲ್ಲಿ 'kyc', 'verify', 'update', 'claim' ತರಹದ ಆಮಿಷದ ಪದಗಳಿವೆ. ನಿಜವಾದ ಬ್ಯಾಂಕ್ ವಿಳಾಸಗಳು ಚಿಕ್ಕ ಮತ್ತು ಸರಳ."}),
    "hyphens": (10,
        {"en": "The address has many hyphens (-). Scammers join words with hyphens to imitate real names.",
         "hi": "पते में कई हाइफ़न (-) हैं। ठग असली नाम की नकल करने के लिए शब्द जोड़ते हैं।",
         "kn": "ವಿಳಾಸದಲ್ಲಿ ಹಲವು ಹೈಫನ್ (-) ಇವೆ. ವಂಚಕರು ನಿಜವಾದ ಹೆಸರಿನ ನಕಲಿಗಾಗಿ ಪದಗಳನ್ನು ಜೋಡಿಸುತ್ತಾರೆ."}),
    "http": (10,
        {"en": "The link is not secure (http, not https).",
         "hi": "यह लिंक सुरक्षित नहीं है (http है, https नहीं)।",
         "kn": "ಈ ಲಿಂಕ್ ಸುರಕ್ಷಿತವಲ್ಲ (http, https ಅಲ್ಲ)."}),
    "punycode": (30,
        {"en": "The address uses disguised special letters that can look like normal ones.",
         "hi": "पते में ऐसे खास अक्षर हैं जो असली अक्षरों जैसे दिख सकते हैं।",
         "kn": "ವಿಳಾಸದಲ್ಲಿ ಸಾಮಾನ್ಯ ಅಕ್ಷರಗಳಂತೆ ಕಾಣುವ ವಿಶೇಷ ಅಕ್ಷರಗಳಿವೆ."}),
    "at_sign": (30,
        {"en": "The link contains '@', a trick to make a fake site look like a real one.",
         "hi": "लिंक में '@' है, जो नकली साइट को असली जैसा दिखाने की चाल है।",
         "kn": "ಲಿಂಕ್‌ನಲ್ಲಿ '@' ಇದೆ, ನಕಲಿ ಸೈಟ್ ಅನ್ನು ನಿಜವಾದಂತೆ ತೋರಿಸುವ ತಂತ್ರ."}),
    "official": (0,
        {"en": "This is an official website address.",
         "hi": "यह आधिकारिक वेबसाइट का पता है।",
         "kn": "ಇದು ಅಧಿಕೃತ ವೆಬ್‌ಸೈಟ್ ವಿಳಾಸ."}),
}


def _flag(fid, **fmt):
    w, texts = T[fid]
    return {"id": fid, "weight": w, "why": {k: v.format(**fmt) for k, v in texts.items()}}


def check_url(raw: str) -> dict:
    url = raw.rstrip(".,;:!?)\"'")
    full = url if re.match(r"https?://", url, re.I) else "http://" + url
    parsed = urlparse(full)
    host = (parsed.hostname or "").lower()
    ext = _extract(host)
    reg, label, suffix = ext.registered_domain, ext.domain, ext.suffix
    flags = []

    trusted = reg in ALL_OFFICIAL or suffix.endswith(("gov.in", "nic.in")) or suffix == "bank.in"
    if trusted and "@" not in parsed.netloc:
        return {"url": url, "domain": reg or host, "score": 0, "flags": [_flag("official")], "trusted": True}

    if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host):
        flags.append(_flag("ip"))
    if reg in SHORTENERS or host in SHORTENERS:
        flags.append(_flag("shortener", d=reg or host))
    if "@" in parsed.netloc:
        flags.append(_flag("at_sign"))
    if host.startswith("xn--") or ".xn--" in host:
        flags.append(_flag("punycode"))

    # look-alike of a known brand
    for brand, offs in OFFICIAL.items():
        if _brand_in_label(brand, label):
            flags.append(_flag("lookalike", d=reg, b=brand.upper(), o=", ".join(sorted(offs)[:2])))
            break
    else:
        # typo-squatting: 1-2 letters different from an official name
        for off in ALL_OFFICIAL:
            off_label = off.split(".")[0]
            if len(label) >= 6 and 0 < _lev(label, off_label) <= 1:
                flags.append(_flag("typosquat", d=reg, o=off))
                break

    if suffix in BAD_TLDS:
        flags.append(_flag("tld", t=suffix))
    if KEYWORDS.search(label):
        flags.append(_flag("keywords"))
    if label.count("-") >= 2:
        flags.append(_flag("hyphens"))
    if parsed.scheme == "http":
        flags.append(_flag("http"))

    score = min(100, sum(f["weight"] for f in flags))
    return {"url": url, "domain": reg or host, "score": score, "flags": flags, "trusted": False}


def analyze_links(text: str) -> list:
    seen, out = set(), []
    for m in URL_RE.finditer(text):
        u = m.group(1).rstrip(".,;:!?)\"'")
        if u.lower() not in seen:
            seen.add(u.lower())
            out.append(check_url(u))
    return out
