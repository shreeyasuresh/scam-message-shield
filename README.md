# Scam Message Shield

Paste a suspicious SMS, link, or call transcript. It returns:
1. **Verdict**: Safe / Suspicious / Scam, with a 0-100 risk score
2. **Red flags**, each explained in simple language (English, Hindi, Kannada)
3. **What to do next** (don't click, don't share OTP, call 1930 ...)

Built for the Portfolio Building project, problem statement F5 (Finance).

## Run it (Mac / Linux)
```bash
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt
python train.py            # trains the text classifier (about 10 s); the app also does this on first run
streamlit run app.py       # opens http://localhost:8501
python eval.py             # accuracy on tests/demo_messages.csv
python eval.py tests/blind_messages.csv
```
Optional AI explainer: `export ANTHROPIC_API_KEY=...` before `streamlit run app.py`.
Without a key it falls back to rule-based explanations, so the demo never breaks.
Optional call recordings: `pip install openai-whisper` (needs ffmpeg).

## How it works
```
message ─┬─> Layer 1  Text classifier   TF-IDF + logistic regression      -> ML score
         ├─> Layer 2  Red-flag rules    regex rules, plain-language texts -> rule score + flags
         ├─> Layer 3  Link checker      tldextract + heuristics           -> link score
         └─> scoring.py  weighted mix + safety floors                     -> risk 0-100, verdict
                         └─> Layer 4  Explainer (Claude API or templates) -> explanation + next steps
```
| File | Job |
|---|---|
| `shield/classifier.py`, `train.py` | Layer 1: normalise text, train and load the model |
| `shield/rules.py` | Layer 2: 13 red-flag rules (+1 context-based) with English/Hindi/Kannada explanations |
| `shield/links.py` | Layer 3: shortener, look-alike domain, typo-squat, odd TLD, IP, hyphens, http |
| `shield/scoring.py` | Combines layers; thresholds: <30 Safe, 30-59 Suspicious, >=60 Scam |
| `shield/explainer.py` | Claude writes a simple explanation; template fallback when offline |
| `shield/calls.py` | Optional Whisper speech-to-text for call recordings |
| `app.py` | Streamlit interface |

Design choices worth explaining to examiners:
* **ML + rules + link checks**: the ML model alone over-flags genuine bank alerts, so rules and link checks must back it up. A critical rule (asks for OTP/PIN, asks for money first, asks to install a remote app) sets a minimum risk of 65.
* **Negation handling**: "Do not share your OTP" in a genuine message is not flagged; "Tell me the OTP" is.
* **LLM only explains**: the verdict comes from the three layers; the "what to do" steps come from fixed, reviewed templates. The LLM cannot change the verdict or invent advice.
* **Privacy**: classification, rules and link checks run locally and nothing is stored. Message text is sent to the Anthropic API only if the key is set and the checkbox is on.

## Data and acknowledgements
* SMS Spam Collection (Almeida and Hidalgo, UCI Machine Learning Repository): 5,574 SMS. Copy used from the public pycon-2016-tutorial repo by Kevin Markham.
* `data/indian_messages.csv`: 109 messages written by us (Indian-style scams, Hinglish, and genuine bank/UPI/OTP/delivery messages), weighted 5x in training.
* Libraries: scikit-learn, Streamlit, tldextract, pandas, Anthropic API, OpenAI Whisper (optional).

## Results (be honest in the report)
* Classifier hold-out (20% unseen, `train.py`): about 98.5% accuracy, but 1,115 of the 1,136 test messages are the English UCI set. Only about 22 are Indian-style, so Indian-style accuracy is **not** reliably measured.
* `tests/demo_messages.csv` (18 messages): 18/18. **Caution:** we tuned rules while building on this set, so it is not a clean test.
* `tests/blind_messages.csv` (12 messages, run once before any tuning): 10/12 exact; 12/12 for safe vs not-safe. Both misses were scams rated Suspicious (a "CBI arrest" message and a look-alike `amzn-...` renewal link). No genuine message was flagged as Scam.
* Treat all of these as small samples, not proof of real-world accuracy.

## Limitations (also say these in the viva)
* Small hand-written Indian dataset; the UCI data is English and from 2000s UK/Singapore.
* Link checker judges only the shape of the address; it does not visit the page or check reputation lists.
* Rules are English/Hinglish only; Hindi/Kannada script input is not detected yet.
* Brand look-alike list covers about 20 Indian brands; abbreviations like `amzn` are missed.
* Call checking works on a transcript; live call interception is not done.
* A cleverly worded scam with no known trigger phrases can score low. This tool helps, it does not replace caution.

## Future scope
Native-script (Hindi/Kannada) detection, Android SMS integration, live call screening, report-to-1930 button, larger real-world labelled data, URL reputation and WHOIS-age checks, family-alert mode for elders.
