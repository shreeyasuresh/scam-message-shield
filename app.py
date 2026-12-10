"""Scam Message Shield - Streamlit app.   Run:  streamlit run app.py"""
import csv
import os
import tempfile
from pathlib import Path

import streamlit as st

from shield import calls
from shield.classifier import MODEL_PATH
from shield.explainer import explain
from shield.scoring import ADVICE, VERDICT_LABEL, analyze

st.set_page_config(page_title="Scam Message Shield", page_icon="🛡️", layout="centered")

# first run on a fresh machine: train the model automatically
if not MODEL_PATH.exists():
    with st.spinner("First run: training the model (about 10 seconds)..."):
        import subprocess, sys
        subprocess.run([sys.executable, "train.py"], check=True)

LANGS = {"English": "en", "हिन्दी": "hi", "ಕನ್ನಡ": "kn"}
UI = {
    "en": {"title": "Scam Message Shield", "sub": "Paste an SMS, a link, or what a caller said. Get a verdict, the red flags, and what to do.",
           "paste": "Paste the suspicious message or link here", "check": "Check it", "verdict": "Verdict", "risk": "Risk score",
           "flags": "Red flags found", "links": "Link check", "todo": "What to do next", "none": "No red flags found.",
           "layers": "How the score was built (for the curious)", "empty": "Please paste a message first.",
           "ai": "Use AI to write the explanation (sends the message text to the Anthropic API)", "src_claude": "Explanation written by Claude AI",
           "src_tpl": "Explanation from built-in rules (offline)", "sample": "Or try an example", "none_sample": "-- choose --",
           "found": "Found in message"},
    "hi": {"title": "स्कैम मैसेज शील्ड", "sub": "कोई SMS, लिंक या कॉल में कही बात यहाँ डालें। आपको नतीजा, खतरे के संकेत और आगे क्या करें, यह मिलेगा।",
           "paste": "संदिग्ध संदेश या लिंक यहाँ चिपकाएँ", "check": "जाँचें", "verdict": "नतीजा", "risk": "खतरे का स्कोर",
           "flags": "खतरे के संकेत", "links": "लिंक की जाँच", "todo": "आगे क्या करें", "none": "कोई खतरे का संकेत नहीं मिला।",
           "layers": "स्कोर कैसे बना (जिज्ञासुओं के लिए)", "empty": "पहले कोई संदेश डालें।",
           "ai": "समझाने के लिए AI इस्तेमाल करें (संदेश का टेक्स्ट Anthropic API को जाता है)", "src_claude": "समझाइश Claude AI ने लिखी",
           "src_tpl": "समझाइश बिल्ट-इन नियमों से (ऑफ़लाइन)", "sample": "या कोई उदाहरण आज़माएँ", "none_sample": "-- चुनें --",
           "found": "संदेश में मिला"},
    "kn": {"title": "ಸ್ಕ್ಯಾಮ್ ಮೆಸೇಜ್ ಶೀಲ್ಡ್", "sub": "SMS, ಲಿಂಕ್ ಅಥವಾ ಕರೆಯಲ್ಲಿ ಹೇಳಿದ ಮಾತನ್ನು ಇಲ್ಲಿ ಹಾಕಿ. ತೀರ್ಪು, ಎಚ್ಚರಿಕೆ ಲಕ್ಷಣಗಳು ಮತ್ತು ಮುಂದೆ ಏನು ಮಾಡಬೇಕು ಎಂದು ಸಿಗುತ್ತದೆ.",
           "paste": "ಅನುಮಾನಾಸ್ಪದ ಸಂದೇಶ ಅಥವಾ ಲಿಂಕ್ ಇಲ್ಲಿ ಹಾಕಿ", "check": "ಪರಿಶೀಲಿಸಿ", "verdict": "ತೀರ್ಪು", "risk": "ಅಪಾಯದ ಸ್ಕೋರ್",
           "flags": "ಕಂಡುಬಂದ ಎಚ್ಚರಿಕೆ ಲಕ್ಷಣಗಳು", "links": "ಲಿಂಕ್ ಪರಿಶೀಲನೆ", "todo": "ಮುಂದೆ ಏನು ಮಾಡಬೇಕು", "none": "ಯಾವುದೇ ಎಚ್ಚರಿಕೆ ಲಕ್ಷಣ ಕಂಡುಬಂದಿಲ್ಲ.",
           "layers": "ಸ್ಕೋರ್ ಹೇಗೆ ಬಂತು (ಆಸಕ್ತರಿಗೆ)", "empty": "ಮೊದಲು ಸಂದೇಶ ಹಾಕಿ.",
           "ai": "ವಿವರಣೆ ಬರೆಯಲು AI ಬಳಸಿ (ಸಂದೇಶದ ಪಠ್ಯ Anthropic API ಗೆ ಹೋಗುತ್ತದೆ)", "src_claude": "ವಿವರಣೆಯನ್ನು Claude AI ಬರೆದಿದೆ",
           "src_tpl": "ವಿವರಣೆ ಅಂತರ್ನಿರ್ಮಿತ ನಿಯಮಗಳಿಂದ (ಆಫ್‌ಲೈನ್)", "sample": "ಅಥವಾ ಉದಾಹರಣೆ ಪ್ರಯತ್ನಿಸಿ", "none_sample": "-- ಆಯ್ಕೆಮಾಡಿ --",
           "found": "ಸಂದೇಶದಲ್ಲಿ ಸಿಕ್ಕಿದ್ದು"},
}


@st.cache_data
def load_samples():
    p = Path("tests/demo_messages.csv")
    return [(r["text"], r["expected"]) for r in csv.DictReader(open(p, encoding="utf-8"))] if p.exists() else []


CALL_SAMPLE = ("Hello sir, I am calling from the cyber crime department. Your Aadhaar is linked to a money laundering case. "
               "Do not disconnect the call. To verify, install AnyDesk and transfer the money to an RBI safe account immediately.")


def show_result(text: str, lang: str, use_llm: bool):
    t = UI[lang]
    res = analyze(text)
    label = VERDICT_LABEL[res.verdict][lang]
    box = {"safe": st.success, "suspicious": st.warning, "scam": st.error}[res.verdict]
    icon = {"safe": "✅", "suspicious": "⚠️", "scam": "🚨"}[res.verdict]
    box(f"## {icon} {label}")
    c1, c2 = st.columns([1, 3])
    c1.metric(t["risk"], f"{res.risk}/100")
    c2.progress(res.risk / 100)

    expl, src = explain(text, res, lang, use_llm)
    st.write(expl)
    st.caption(t["src_claude"] if src == "claude" else t["src_tpl"])

    st.subheader(t["flags"])
    if not res.flags and not any(f["id"] != "official" for l in res.links for f in l["flags"]):
        st.write(t["none"])
    for f in res.flags:
        with st.expander(("🔴 " if f["critical"] else "🟠 ") + f["title"][lang], expanded=True):
            st.write(f["why"][lang])
            st.caption(f'{t["found"]}: "{f["evidence"]}"')

    if res.links:
        st.subheader(t["links"])
        for l in res.links:
            st.markdown(f"**`{l['domain']}`**  —  {l['score']}/100")
            for lf in l["flags"]:
                st.write(("✅ " if lf["id"] == "official" else "• ") + lf["why"][lang])

    st.subheader(t["todo"])
    for k in res.advice_keys:
        st.write("👉 " + ADVICE[k][lang])

    with st.expander(t["layers"]):
        st.write(f"Text classifier (ML): **{res.ml_score}%** scam-like")
        st.write(f"Red-flag rules: **{res.rule_score}/100**")
        st.write(f"Link checker: **{res.link_score}/100**")
        st.caption("Final risk = weighted mix of the three, with safety floors for critical red flags and dangerous links.")


# ---------------- page ----------------
lang_name = st.sidebar.radio("Language / भाषा / ಭಾಷೆ", list(LANGS))
lang = LANGS[lang_name]
t = UI[lang]
has_key = bool(os.environ.get("ANTHROPIC_API_KEY"))
use_llm = st.sidebar.checkbox(t["ai"], value=has_key, disabled=not has_key)
if not has_key:
    st.sidebar.caption("No ANTHROPIC_API_KEY set: using offline explanations.")
st.sidebar.caption("Your message is analysed on this computer. Nothing is stored.")

st.title("🛡️ " + t["title"])
st.write(t["sub"])

tab_msg, tab_call = st.tabs(["SMS / Link", "📞 Call"])

with tab_msg:
    samples = load_samples()
    choice = st.selectbox(t["sample"], [t["none_sample"]] + [f"{i+1}. {s[0][:60]}" for i, s in enumerate(samples)])
    default = samples[int(choice.split(".")[0]) - 1][0] if choice != t["none_sample"] else ""
    msg = st.text_area(t["paste"], value=default, height=140, key=f"msg_{choice}")
    if st.button(t["check"], type="primary", key="check_msg"):
        if msg.strip():
            show_result(msg, lang, use_llm)
        else:
            st.info(t["empty"])

with tab_call:
    st.write("Paste what the caller said, or upload a recording (needs Whisper).")
    if st.button("Load example call"):
        st.session_state["call_text"] = CALL_SAMPLE
    audio = st.file_uploader("Call recording", type=["wav", "mp3", "m4a"])
    if audio is not None:
        if calls.whisper_available():
            if st.button("Transcribe recording"):
                with st.spinner("Transcribing with Whisper..."):
                    with tempfile.NamedTemporaryFile(delete=False, suffix=Path(audio.name).suffix) as tmp:
                        tmp.write(audio.read())
                    st.session_state["call_text"] = calls.transcribe(tmp.name)
        else:
            st.info("Whisper is not installed. Run: pip install openai-whisper  (and install ffmpeg). You can still paste the transcript.")
    call_text = st.text_area("Call transcript", key="call_text", height=140)
    if st.button(t["check"], type="primary", key="check_call"):
        if call_text.strip():
            show_result(call_text, lang, use_llm)
        else:
            st.info(t["empty"])
